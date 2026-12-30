# Development log

These entries are chronological. Earlier paths and links refer to the
checkout at the time. For the current status and next steps, see the
[roadmap](roadmap.md#remaining-work).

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
The [Windows integration check](https://github.com/skaji/perl-standalone-tls/actions/runs/52279355215)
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

The [5.24.4.1 x64 run](https://github.com/skaji/perl-standalone-tls/actions/runs/52279906098)
passed 465 offline checks and all 544 HTTP::Tiny tests. Its default SSL
backend lacked TLS 1.3, so the four comparison checks in xt/default.t
were skipped. All 11 live checks passed with SSL_CERT_FILE pointing to
the hosted runner's newer Strawberry Perl CA bundle. The
[5.42.0.1 x64 job](https://github.com/skaji/perl-standalone-tls/actions/runs/52279594030/job/161676293193)
also passed the 544 HTTP::Tiny tests. Windows CI covers both distributions
and only makes public requests on explicit dispatch.

Unix regression checks passed on macOS 5.24.4 and 5.44.0 and Linux 5.42.3.
The Go helper also passed the local Go lint script in a temporary module.
Windows support does not change the experimental TLS profile or add system
certificate store integration.

A follow-up check showed that actions-setup-perl prepends a separate copy of
Mozilla::CA to PERL5LIB. Windows CI now clears PERL5LIB after setup. With
both PERL5LIB and SSL_CERT_FILE cleared, the [isolated 5.24.4.1 run](https://github.com/skaji/perl-standalone-tls/actions/runs/52280495731)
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

The [Windows integration run](https://github.com/skaji/perl-standalone-tls/actions/runs/52286840527)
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

## 2026-12-28 — ChaCha20 block generation

The old block function called a lexical subroutine 80 times per 64 bytes.
Each call copied four words out of an array and wrote them back. Keep all
16 words in lexical scalars and inline the eight quarter rounds inside
the ten-iteration loop. Each generated line pairs the XOR of the new sum
with its rotation. The checked-in code comes from
[one quarter-round template](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/develop/generate-chacha20.pl).

### Measurements

On macOS arm64 with Perl 5.44.0 and Go 1.27.5, the
[benchmark](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/develop/README.md#benchmark-chacha20) gave these medians after one
warm-up. The baseline is b6e7e5f, which exposes the original functions
under private names for measurement. The first three rows used seven
samples each and the download used three.

| Workload | Baseline | Inlined | Speedup |
| --- | ---: | ---: | ---: |
| Block generation | 1.641 MiB/s | 4.513 MiB/s | 2.75x |
| ChaCha20, 4 KiB | 1.653 MiB/s | 4.526 MiB/s | 2.74x |
| ChaCha20-Poly1305 open, 4 KiB | 0.832 MiB/s | 1.209 MiB/s | 1.45x |
| 10 MiB HTTPS GET | 12.181 s | 8.500 s | 1.43x |

The client negotiated TLS_CHACHA20_POLY1305_SHA256. The default
IO::Socket::SSL backend negotiated TLS_AES_128_GCM_SHA256 and took
14.27 and 15.12 ms in the two runs. These are local HTTP client
comparisons with different cipher suites. A separate run on Perl 5.24.4
improved ChaCha20 throughput from 1.442 to 4.521 MiB/s.

A separate block-only experiment on Perl 5.44.0 compared intermediate
versions using seven timed samples per version.

| Implementation | MiB/s |
| --- | ---: |
| Original | 1.68 |
| Inline with fixed array slices | 1.94 |
| Update fixed array elements directly | 2.64 |
| Lexical scalars, copy back to an array for the final map | 3.24 |
| Explicit final sums | 3.39 |
| Enable integer arithmetic on wide builds | 3.90 |
| Combine the addition and XOR | 4.29 |

Using a bit mask for addition with integer arithmetic achieved 4.01 MiB/s
before combining the addition and XOR. Moving the rotation mask after
the left shift gave 3.93 MiB/s. Unrolling two double rounds or all ten
with the same addition mask gave 3.75 or 3.06 MiB/s. Keep the loop.
The fastest mask variant reached 4.62 MiB/s with combined operations,
but a shared implementation using remainder avoids a second code path.
On an i686 Perl with 32-bit integers, masking the sum of 0xffffffff and
0xfffffffc returned 0xffffffff instead of 0xfffffffb. Keep `% WORD` and
enable `integer` only when signed sums fit. The all-ones block test
exercises this boundary.

### Verification

* Compared 1,024 random keys, nonces and inputs, including record and
  block boundaries, against Node.js 26.15.1 and the previous implementation
  on macOS and Linux i686 under QEMU. Node supplied raw block and AEAD
  outputs. The previous implementation independently reproduced the AEAD
  bytes. The new implementation also opened every record.
* Cross-compiled Perl 5.40.1 for i686 with both `ivsize` and `ptrsize`
  equal to 4 and `nvsize` equal to 8. All 93 ChaCha20-Poly1305 and record
  tests passed there and on native Linux arm64.
* On macOS, `prove -lr t xt` passed 757 tests on each of the 11 stable
  Perl series from 5.24 through 5.44. The live HTTPS tests stayed disabled.
  The HTTP::Tiny fork passed 43 additional offline tests on Perl 5.44.0.
  Both threaded 5.24.4 and 5.44.0 passed the 58 ChaCha20-Poly1305 tests.

Authenticated decryption still takes about 207 ms per 256 KiB compared
with 55 ms for the stream alone. Measure Poly1305 separately next.

## 2026-12-28 — Poly1305

Use five 26-bit limbs on Perls with 64-bit integers. This reduces the
number of limb products per block from 100 to 25. The implementation
folds high products into the low limbs, uses a fixed carry sequence and
packs the tag in four words. The intermediate bounds are documented in
[ChaCha20Poly1305.pm](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/lib/Perl/Pure/TLS/ChaCha20Poly1305.pm).
The existing 13-bit implementation remains the fallback for 32-bit
integers. The choice depends on Perl's integer width, not pointer size.

### Performance

Compared 16891c7 (old implementation with the new benchmark) and
9690533 on macOS arm64 with Perl 5.44.0 and Go 1.27.5. Used the
[benchmark commands](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/develop/README.md#benchmark-chacha20) with one warm-up
and medians of seven samples for the primitives and three for HTTPS.

| Workload | Before | After | Speedup |
| --- | ---: | ---: | ---: |
| Poly1305, 16 bytes | 0.495 MiB/s | 8.058 MiB/s | 16.3x |
| Poly1305, 64 bytes | 1.062 MiB/s | 14.849 MiB/s | 14.0x |
| Poly1305, 1 KiB | 1.656 MiB/s | 20.279 MiB/s | 12.2x |
| Poly1305, 4 KiB | 1.698 MiB/s | 20.893 MiB/s | 12.3x |
| Poly1305, 16 KiB | 1.712 MiB/s | 21.342 MiB/s | 12.5x |
| ChaCha20-Poly1305 open, 4 KiB | 1.204 MiB/s | 3.559 MiB/s | 2.96x |
| 10 MiB HTTPS GET | 8.448 s | 2.866 s | 2.95x |

Both downloads negotiated TLS_CHACHA20_POLY1305_SHA256. The default
IO::Socket::SSL backend negotiated TLS_AES_128_GCM_SHA256 and took
13.30 and 13.46 ms, respectively. A five-sample repeat of the optimized
client gave a median of 2.884 s. A separate instrumented run attributed
80.4% of the download time to `_crypt` and 17.1% to `_poly1305`.

### Experiments

The 4 KiB microbenchmarks below used 64-bit Perl 5.44.0. Intermediate
versions ran separately from the comparison above.

* With 13-bit limbs, unpacking four words per block reached 2.00 MiB/s.
  Expanding the products into scalar expressions reached 3.68 MiB/s.
  Inlining carries and packing the tag reached 4.91 MiB/s. Keep the
  smaller fallback to avoid maintaining 100 explicit product terms.
* A 26-bit version with nested loops reached 6.56 MiB/s. Expanding the
  products and using integer arithmetic reached 21.21 MiB/s. Unpacking
  four 32-bit words per block reached 21.95 MiB/s. Combining carries
  with product sums gave 21.93 MiB/s. Unpacking the whole message into
  an array gave 20.92 MiB/s.
* Two 64-bit loads reached 22.69 MiB/s. Four unsigned 32-bit loads keep
  the input words positive under `use integer` and avoid relying on signed
  shifts of values with bit 63 set. The test suite also loads this
  module on Perls without 64-bit integer support.

### Correctness checks

* The [Math::BigInt reference](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/t/poly1305.t) covers all final block
  lengths, maximal clamped coefficients, pad overflow and a carry that
  leaves the second limb at exactly 2^26 before final reduction.
* On macOS Perl 5.24.4 and 5.44.0, 10,000 deterministic inputs matched
  Python integer arithmetic and the old implementation, including a
  1 MiB message. Another 1,024 cases matched Node.js 26.15.1 for raw
  ChaCha20 blocks and authenticated encryption. The Perl client opened
  every record. The same Node.js cases passed on i686 under QEMU.
* All 144 Poly1305, AEAD and record tests passed on native Linux arm64,
  i686 Perl 5.40.1 with 32-bit integers under QEMU and threaded macOS
  Perls 5.24.4 and 5.44.0. The HTTP::Tiny fork passed 43 offline checks
  on 5.44.0 and 39 on 5.24.4, where the default SSL backend was unavailable.
* On macOS, `prove -lr t xt` passed 808 tests on each of the 11 stable
  Perl series from 5.24 through 5.44. Public HTTPS tests stayed disabled.

## 2026-12-28 — Bitsliced ChaCha20

The block counter is the only initial word that varies within a record.
For large buffers, `_crypt` now generates 64, 128 or 256 blocks in
parallel using Perl byte strings. Short messages, trailing blocks and
the Poly1305 key at counter zero still use `_block`. This keeps the
existing public interface, round count and authentication order.

### Data layout

One string holds a row of four words. For 64 blocks, each bit position
occupies a 32-byte plane, with eight bytes per column. The most significant
plane comes first. Moving a plane rotates every word, and permuting
columns inside each plane aligns the diagonals.

For addition, XOR identifies bits that propagate a carry and AND identifies
bits that generate one. Five prefix steps combine spans of 1, 2, 4, 8
and 16 bits. A substring starting one plane later shifts every word left
without spilling into a neighboring block. The same addition handles
the final sum with the initial state.

The output starts in byte-position order. The code gathers each output
bit with `unpack 'b*'`, maps ASCII zero and one to their byte weights,
and combines the eight strings with OR. Six masked swaps transpose each
64-by-64 byte matrix into block order. Only permutation indices and
public counters are cached.

### Measurements

Used the [benchmark](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/develop/README.md#benchmark-chacha20) on macOS arm64 with
Perl 5.44.0 and Go 1.27.5. The old code was dfdd370 with the same scalar
implementation as e63e32b. The new implementation was 88f313a.
After one warm-up the primitive timings use seven samples and the
loopback timings use five. The table shows medians.

| Workload | Before | After | Speedup |
| --- | ---: | ---: | ---: |
| Single block | 4.572 MiB/s | 4.564 MiB/s | 1.00x |
| ChaCha20, 4 KiB | 4.627 MiB/s | 15.871 MiB/s | 3.43x |
| ChaCha20-Poly1305 open, 4 KiB | 3.694 MiB/s | 8.586 MiB/s | 2.32x |
| 10 MiB HTTPS GET | 2.792 s | 1.219 s | 2.29x |

Both runs used TLS_CHACHA20_POLY1305_SHA256. IO::Socket::SSL negotiated
TLS_AES_128_GCM_SHA256 and took 12.27 and 12.74 ms respectively.
Separate timing around `_crypt` and `_poly1305` attributed about 55%
and 40% of the optimized download to those functions.

A separate `sizes` run measured 4.32 to 14.49 MiB/s at 4097 bytes
and 4.41 to 24.51 MiB/s at 16 KiB. The parallel path starts at 1985
bytes. At 4097 bytes, one scalar block after a batch of 64 was faster
than computing a batch of 128. The same tradeoff applies above 8192
bytes. At 64 bytes and 1 KiB the scalar path remained in use.

In an additional experiment a temporary copy of the Go fixture wrote
640 chunks of 16 KiB instead of 2560 chunks of 4 KiB for the same
10 MiB response. Five-run medians went from 2.836 to 0.931 s
(10.74 MiB/s). Server write size affects both implementations.
Keep the original fixture for comparisons with previous results.

Parallel processing uses more memory. Across five fresh processes
encrypting 16624 bytes 50 times, median peak process RSS reported by
`/usr/bin/time -l` rose from 6.39 to 7.39 MiB.

### Alternatives measured at 4 KiB

* **Scalar operations.** Joining statements reduced the entries between
  `enteriter` and `leaveloop` in `B::Concise` from 548 to 517 and reached
  4.81 MiB/s. Masking sums on 64-bit builds and reusing the three
  counter-independent first quarter rounds reached 5.17 MiB/s.
* **Multiple scalar blocks.** Inlining one, two, four or eight independent
  blocks per loop reached 4.59, 4.59, 3.19 and 3.28 MiB/s respectively.
* **SWAR.** Two 32-bit lanes in a signed 64-bit integer reached about
  5 MiB/s. Preventing cross-lane carries and masking rotations consumed
  much of the gain.
* **Packed strings.** XOR over strings with per-word unpacking, addition,
  rotation and repacking reached only 1.41 MiB/s.
* **Bitslicing.** A bit-by-bit carry chain with scalar output conversion
  reached 1.47 MiB/s. Grouping the output conversions and caching the
  public counter planes reached 5.50 MiB/s. Parallel prefix addition
  and the byte transpose made the larger improvement possible.

### Verification

* On Perl 5.24.4 and 5.44.0 all 16625 input lengths from 0 through
  16624 matched the scalar stream for a fixed key and nonce. Another
  1024 cases with random keys and nonces matched the previous implementation
  and Node.js 26.15.1 for authenticated encryption. Each record opened
  correctly. The checked-in tests cover both sides of batch transitions
  and include independent Node.js expectations.
* The 129 ChaCha20-Poly1305 and record checks passed on both threaded
  macOS builds, native Linux arm64 and i686 Perl 5.40.1 under QEMU
  with 32-bit integers. The latter also passed a subset of 41 Node.js
  cases. The HTTP::Tiny fork passed 43 offline checks on 5.44.0 and
  39 on 5.24.4, where the default SSL backend was unavailable.
* On macOS, `prove -lr t xt` passed 844 tests on each of the 11 stable
  Perl series from 5.24 through 5.44. Public HTTPS tests stayed disabled.

## 2026-12-28 — AES-128-GCM prototype

A pure Perl prototype outperformed ChaCha20-Poly1305 on repeated large
downloads by reusing work across records under the same traffic key.
At 751624a the [existing AES-GCM code](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/lib/Perl/Pure/TLS/AESGCM.pm)
took about 20 times as long as ChaCha20-Poly1305 to open 4097 bytes.
The prototype ran outside the checkout. The client still offers
ChaCha20-Poly1305 first.

### Download and record timings

Measured on macOS arm64 with 64-bit Perl 5.44.0, Go 1.27.5 and the
[HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny/commit/69445370b8271a617b367d2aec79ccc167d3f8c0).
The [loopback benchmark](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/develop/README.md#benchmark-chacha20) checked the 10 MiB
body and connection reuse. The table shows medians of five downloads.
An untimed warm-up included the per-key setup. The 4 KiB run used the
original Go server. A temporary copy changed 2560 writes of 4 KiB to
640 writes of 16 KiB, still flushing after every write.

| Server write | ChaCha20-Poly1305 | AES-128-GCM prototype | Speedup | IO::Socket::SSL with AES-128-GCM |
| --- | ---: | ---: | ---: | ---: |
| 4 KiB | 1.220 s | 0.884 s | 1.38x | 13.45 ms |
| 16 KiB | 0.914 s | 0.535 s | 1.71x | 6.60 ms |

The experimental client offered only `TLS_AES_128_GCM_SHA256` for the AES
runs. It used the prototype for incoming records with 4096, 4097, 16384
or 16385 bytes before the tag. Other lengths and all outgoing records
used the existing AES code. The 4 KiB result was still about 66 times
the IO::Socket::SSL time, well above the goal of 10 times.

Separate authenticated decryption measurements used five bytes of
associated data. The table shows medians of seven samples after a warm-up.
The input sizes include the TLS inner content type byte. Each call
verified the 16-byte tag, which does not count toward throughput.

| Input bytes | AES-128-GCM at 751624a | ChaCha20-Poly1305 at 751624a | AES-128-GCM prototype |
| ---: | ---: | ---: | ---: |
| 4097 | 0.40 MiB/s | 8.29 MiB/s | 11.62 MiB/s |
| 16385 | 0.46 MiB/s | 11.20 MiB/s | 20.29 MiB/s |

At 4097 bytes, generating the tag mask and keystream took 5.35 ms and
GHASH took 4.37 ms in the existing code. The prototype brought those
costs to 188 µs and 145 µs respectively.

### How the prototype worked

**AES.** The existing implementation uses a byte for each bit in a plane.
The prototype packed the same bit from eight blocks into each byte and
prepared the round keys in that layout once per size and key. It combined
each record's 96-bit nonce with counter 1 for the tag mask and counters
2 onward for the keystream. It encrypted them together in one batch
rounded up to a multiple of eight blocks.

The [113-gate AES S-box published by NIST](https://github.com/usnistgov/Circuits/blob/master/data/slp/aes/old-2020/aes-sbox-fwd-g113-a32-d27-ad6.slp)
replaced field exponentiation in the data rounds. Perl string AND, XOR
and complement evaluated the circuit across all blocks. The circuit
numbers its inputs and outputs from the most significant bit. The code
grouped byte positions in AES row order, used `substr` for ShiftRows and
combined rotated planes with XOR for MixColumns. Four masked swaps
transposed each 16-by-16 byte tile back into block order.

**GHASH.** For a fixed key and input length, each output bit is the parity
of a fixed subset of input bits. Let `H = AES_K(0^128)` and let `X1`
through `Xm` be the padded associated data, padded ciphertext and final
length block from [SP 800-38D §§6–7](https://doi.org/10.6028/NIST.SP.800-38D).
Expanding the recurrence gives `X1·H^m XOR X2·H^(m-1) XOR … XOR Xm·H`
in the GCM field.

The prototype precomputed those powers and stored 128 masks, one per
output bit. For input block `i`, the column for bit `j` is the product of
the corresponding basis element and `H^(m-i+1)`. The most significant
bit represents the constant term. Each mask spans the entire GHASH
input.

To build the masks in parallel across blocks, start with the bits of
each power in reverse order. Within each 128-bit group, XOR in copies
shifted right by 121, 126 and 127 bits to obtain the mask for output
bit 127. To build rows 0 through 126, start with a zero row. Before
each shift, XOR in row 127 for rows 0, 1, 2 and 7. Shift each group
right by one and insert the corresponding bit of its power at the left.
Prevent shifts from crossing group boundaries.

For each record the prototype ANDed each mask with the input, XORed halves
at eight-byte boundaries down to one word, then folded that word with
shifts of 32, 16, 8, 4, 2 and 1 to obtain its parity. It verified the
tag before returning plaintext.

### Setup costs and limits

The prototype built a context for each traffic key and selected length.
With a five-byte TLS header the masks alone take
`128 × 16 × (2 + ceil(input_bytes / 16))` bytes. Setup includes the AES
round keys, counter layout, hash subkey and GHASH masks. Peak RSS below
is the increase over loading the same modules with no context, measured
with `/usr/bin/time -l` across five fresh processes.

| Input bytes | Setup per context | GHASH masks | Increase in median peak RSS |
| ---: | ---: | ---: | ---: |
| 4097 | ~9 ms | 0.51 MiB | 1.63 MiB |
| 16385 | ~28 ms | 2.01 MiB | 5.64 MiB |

On macOS we tested Perl 5.24.4 and 5.44.0. On each build the prototype
opened 120 records from Node.js 26.15.1 across 1024, 4096, 4097, 16384
and 16385 bytes. It rejected all 480 changes to nonces, associated data,
ciphertexts and tags. These checks cover selected sizes on 64-bit builds.
Timing safety, 32-bit support, arbitrary lengths and the cost of short
requests remain open. See the [next experiments](roadmap.md#record-performance).

## 2026-12-29 — Reusable AES-GCM contexts

[Record](../lib/Perl/Standalone/TLS/Record.pm) now prepares one
[AES-GCM context](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/lib/Perl/Pure/TLS/AESGCM.pm) per traffic key.
The reader and writer never share one. Replacing a record on KeyUpdate
releases the old context. Calling `seal` or `open` with a byte-string key
still works and creates a fresh context for that call. Both AES key
sizes use this implementation. The client still offers ChaCha20 first.

### From the prototype to arbitrary records

* The [earlier prototype](#2026-12-28--aes-128-gcm-prototype) handled
  selected incoming record sizes. Both directions now support every
  permitted length. The NIST 113-gate circuit also runs during key
  expansion. Inlining single-use gates brought the time for ten S-box
  evaluations on 1,040 lanes from about 196 to 157 microseconds.
* The context caches expanded round keys and lazily prepares one of
  eight counter layouts from 16 to 1,056 lanes. Lane zero encrypts zero
  for H, lane one encrypts the initial counter for the tag, and subsequent
  lanes produce the keystream. Counters are permuted before encryption
  so four masked swaps restore block order. Direct substring rotations
  saved about 70 microseconds per ten ShiftRows calls at 272 lanes.
* GHASH starts with a 2 KiB basis. Expanding every input bit to a
  16-byte mask lets string operations combine the selected products.
  For a 65-byte record this reduced GHASH from about 158 to 33
  microseconds compared with iterating over bits in Perl.
* The first three padded GHASH inputs over 384 bytes use that basis.
  Subsequent large inputs select 67, 259 or 1,027 blocks, including the
  TLS header, partial block and length field. Only the largest table
  built so far survives. Shorter batches use its suffix. Longer inputs
  carry the previous sum into the next batch. A fixed 259-block limit
  reduced memory but took about 763 microseconds for GHASH at 16,385
  bytes, compared with 427 for 1,027 blocks before the final tuning.
* Each row folds its tail onto a power-of-two prefix. Reducing all
  128 remaining 64-byte groups together avoids per-row integer
  conversions and the need for a separate 32-bit path. A bit-count
  checksum was fast but Perl 5.40.1 implements it with data-indexed
  lookups in `pp_pack.c`. We retained the XOR folds. The S-box uses
  no secret-indexed substitution table. The tag check still examines
  all 16 bytes before releasing plaintext. These observations do not
  establish constant-time behavior or secure erasure in Perl.

### Measurements

Apple M2, macOS arm64, 64-bit Perl 5.44.0, Go 1.27.5 and the
[HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny/commit/69445370b8271a617b367d2aec79ccc167d3f8c0).
See the [benchmark commands](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/develop/README.md#benchmark-aes-gcm). All sizes
below exclude the authentication tag. The old implementation at
`cea7da1` expanded the key on every call.

Median authenticated decryption times in milliseconds over nine
samples after warm-up. The S-box column isolates `6bed40f`. First and
fourth refer to a fresh context receiving the same record size.
The fourth large record includes building the masks. Warm figures
include authentication, with setup spread over previous records.

| Bytes | Old AES | S-box only | First AES | Fourth AES | Warm AES | Warm ChaCha20-Poly1305 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 65 | 2.4460 | 0.9035 | 0.4818 | 0.1690 | 0.1726 | 0.0651 |
| 1,025 | 4.7942 | 2.8700 | 0.8931 | 1.3249 | 0.2504 | 0.3952 |
| 4,097 | 12.7698 | 9.1945 | 2.3091 | 4.7920 | 0.3857 | 0.6172 |
| 16,385 | 45.4830 | 34.3355 | 7.5450 | 17.9701 | 0.8685 | 1.8769 |

Key expansion took 0.101 ms. At 4,097 and 16,385 bytes, respectively,
counter generation took 0.225 and 0.455 ms and GHASH took 0.170 and
0.404 ms, measured separately. Warm AES-128-GCM opened 10.13 and
17.99 MiB/s and sealed 10.16 and 17.82 MiB/s. On Perl 5.24.4 the
corresponding open rates were 10.83 and 21.37 MiB/s. Cycling through
all four lengths on Perl 5.44.0 gave 11.90 MiB/s for AES and
6.90 MiB/s for ChaCha20-Poly1305.

A separate cumulative test started with a new key and opened consecutive
records with distinct nonces. With either 4,097 or 16,385 bytes per
record, ChaCha20 was still ahead at 32 records and AES was ahead at 64.
At 64 records the median of seven runs was 33.45 vs 39.67 ms for the
smaller size and 90.07 vs 121.25 ms for the larger size (AES first).
The crossover depends on the workload and excludes the handshake.

Median GET times in milliseconds for the verified loopback server,
five samples per case after warm-up. New connections include the TLS
handshake. The reuse runs check the same connection ID before and
after the timed requests. Server write size can differ from record size.

| Response | Connection | AES-128-GCM | ChaCha20-Poly1305 | IO::Socket::SSL with AES-128-GCM |
| --- | --- | ---: | ---: | ---: |
| Short | New | 198.236 | 201.125 | 2.056 |
| Short | Reused | 0.534 | 0.396 | 0.177 |
| 10 MiB / 4 KiB writes | New | 1212.338 | 1768.182 | 19.692 |
| 10 MiB / 4 KiB writes | Reused | 1010.116 | 1578.781 | 16.166 |
| 10 MiB / 16 KiB writes | New | 801.672 | 1387.307 | 10.011 |
| 10 MiB / 16 KiB writes | Reused | 589.977 | 1195.206 | 7.813 |

For reused downloads AES was 1.56x faster than ChaCha20 with 4 KiB
writes and 2.03x faster with 16 KiB writes. It still took about
62 and 76 times as long as IO::Socket::SSL, above the 10x goal.
The short reused request favored ChaCha20.

### Memory and checks

The 259- and 1,027-block masks occupy 0.51 and 2.01 MiB respectively.
Median peak RSS increases in MiB over a zero-context process, measured
with `/usr/bin/time -l` across five processes per cell, include Perl
allocations and temporary storage.

| Input bytes | One key | Four keys | Eight keys |
| ---: | ---: | ---: | ---: |
| 4,097 | 1.70 | 4.03 | 6.73 |
| 16,385 | 6.30 | 15.23 | 26.86 |

As a separate check, four simultaneous HTTP::Tiny connections each
streamed a response through a callback. Process RSS grew by 4.7 MiB
with 64 KiB bodies written in 4 KiB chunks and 19.4 MiB with 10 MiB
bodies written in 16 KiB chunks. All four connection IDs stayed the same.

* On Perl 5.24.4 and 5.44.0, seal and open matched Node.js 26.15.1
  at all 16,625 lengths from 0 through 16,624. On each Perl, 1,024
  further AES-128 and AES-256 records matched and all 4,096 changes
  to nonces, associated data, ciphertexts and tags were rejected.
* All eleven stable macOS Perl series from 5.24 through 5.44 passed
  the offline suite with the HTTP::Tiny fork. The default-backend
  checks ran on 5.42 and 5.44 (966 tests), and skipped on earlier
  builds without those dependencies (962 tests). Public live requests
  were disabled. Native Linux arm64 Perl 5.42.3 passed 852 tests
  without the Go fixture.
* The AES and record tests passed on threaded macOS Perl 5.24.4 and
  5.44.0 and on i686 Perl 5.40.1 with 32-bit integers under QEMU
  (173 tests each). The i686 build also matched 44 Node.js records
  and rejected 44 mutations, including checks at table boundaries.

## 2026-12-29 — Faster AES rounds and tiled GHASH

Combine the AES round operations, fold the last ShiftRows into the output
permutation and apply the last round key in byte order. Generate counter
planes 16 lanes at a time. Only the counter and permutation tables are
shared between keys, at most 160 KiB of payload per interpreter.

Group GHASH masks into tiles of 32 rows by 128 bytes. Fold matching input
stripes across all 32 rows at once, then reduce each row to one parity
bit. The three capacities are 72, 264 and 1,032 blocks. A larger input is
processed in order with the previous sum included in the next batch.

On an M2 with Perl 5.44.0, the median of seven warm authenticated opens
took 0.250 ms at 4,097 bytes and 0.617 ms at 16,385 bytes. On the fourth
large record the corresponding times including setup were 5.17 and
20.10 ms. With a reused HTTP::Tiny connection and five samples per row,
10 MiB took 663 ms (4 KiB server writes) or 416 ms (16 KiB writes).
IO::Socket::SSL took 17.58 and 8.61 ms in the same run.

The HTTP::Tiny offline suite passed 966 tests. Seal and open matched Node
for all 16,625 lengths and 1,024 mixed-key examples. All 4,096 modified
records were rejected. The 173 AES and record tests also passed on Perl
5.24.4 and i686 Perl 5.40.1 under QEMU.

## 2026-12-29 — Linux kTLS receive experiment

Moved nonblocking reads and decoded record dispatch into separate methods
so the development subclass can use recvmsg while retaining the existing
deadline, error and post-handshake handling. Linux owns only the receive
direction after verification and a complete record boundary.

The initial median of three reused 10 MiB downloads on Linux x86-64
6.12 (Perl 5.40.1) was 35.82 / 29.65 ms at 4 / 16 KiB server writes,
against 47.84 / 20.72 ms with IO::Socket::SSL. On arm64 Linux 6.18.71
(Perl 5.42.3) the medians were 9.79 / 7.87 ms against 13.86 / 6.92 ms.
A fresh connection still paid the full Perl handshake cost. The kernel
RX counters increased by ten per run, matching the number of test
connections. Both ends used a local Go fixture with a verified chain.

Linux 6.12 rejected a second TLS_RX and the wrapper discarded the
connection. Linux 6.18.71 delivered queued data under the updated key.
A KeyUpdate split after three bytes caused the kernel to stop receiving
before the last two arrived. The experiment rejects this case explicitly.
The socket checks passed on x86-64 including ChaCha20 (56 assertions)
and arm64 with both AES suites (48 assertions). The Go loopback checks
also passed on both hosts, using AES in place of ChaCha20 on the custom
arm64 kernel without that algorithm. The normal macOS suite passed
966 assertions with the HTTP::Tiny fork.

## 2026-12-29 — Shorter GHASH setup

Transpose the one-block basis once and separate copies by a zero byte,
so 16 copies of the input bit mask suffice for a product. Generate the
first 15 rows of the long-record table bit by bit, then advance eight
interleaved rows one byte at a time. The payload of the small basis is
now 2,064 bytes. The public index permutation is shared across keys.

On the M2 the median fourth open fell from 5.17 to 2.04 ms at 4,097
bytes and from 20.10 to 7.35 ms at 16,385 bytes. The first opens took
1.02 and 2.16 ms. Node differential tests passed for all lengths and
1,024 mixed-key inputs. All 4,096 mutations failed, and all 173 i686
AES and record assertions passed.

## 2026-12-29 — Fresh connection cost

A verified AES request to the RSA loopback fixture initially spent about
112 ms on X25519 and 78 ms checking three public RSA signatures on an M2.
That alone exceeded the download budget for some fresh connections.

The [RFC 7748 ladder](https://www.rfc-editor.org/rfc/rfc7748.html#section-5)
now uses ref10's [alternating limb widths](https://github.com/jedisct1/libsodium/blob/1.0.20-RELEASE/src/libsodium/include/sodium/private/ed25519_ref10_fe_25_5.h)
on 64-bit Perl, retaining 15 smaller limbs on 32-bit Perl. Both paths
use the [fixed inversion chain](https://github.com/jedisct1/libsodium/blob/1.0.20-RELEASE/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c#L54-L106).
The ladder still uses masked swaps and a fixed iteration count. This
does not establish constant-time execution in Perl.

For public RSA verification with exponent 65537 on 64-bit Perl, use
27-bit limbs and Montgomery products. The signature range check still
precedes arithmetic, and the full encoded message is verified as before.
Other exponents and 32-bit Perls use the existing Math::BigInt path.

With both changes, a fresh short GET took 47.7 ms (median of five).
The HTTP::Tiny suite passed 971 assertions on 5.24.4 and 975 on 5.44.0.
Checks included the 1,000-iteration RFC 7748 test, independent Node.js
key agreements, Go RSA-PSS signatures at 2049, 2052, 2053 and 4096 bits,
and rejection of altered messages. Both narrow paths ran under QEMU.
The Go fixture generator passed formatting, build, test and lint checks
in a temporary module.

## 2026-12-29 — Batch adjacent application records

A nonblocking read can now collect up to 128 KiB on an established
connection. When two or four complete AES records of the same size are
already available, interleave their distinct counters in the same AES
planes. Verify each record with its own tag and sequence number. Only a
run of unpadded application records can advance the sequence in bulk.
Stop at the first different inner type or padding and replay under the
normal parser before inspecting subsequent records with possibly new keys.

Keep masks for at most 520 GHASH blocks per direction and fold their
columns diagonally to reduce the cost of the final parity calculation.
The largest mask table is now about 1 MiB. With the new handshake and
one process, initial M2 medians for reused connections were 434 / 336 ms
for 10 MiB at 4 / 16 KiB writes. The preceding reusable-context version
took 1,010 / 590 ms.

Added offline tests with independent ciphertext digests for both AES
suites and all batch sizes. Separate Node.js cases covered padding,
fragmented controls, KeyUpdate inside a batch and corruptions in each
lane on 5.24 and 5.44. The ordinary suite passed 1,025 assertions, and
the HTTP::Tiny fork passed its 544 offline assertions.

## 2026-12-29 — Share GHASH input across two sets of 64 output bits

Each 129-byte input chunk now expands once for both halves of the
authentication result. Left-padding the mask rows and data to a multiple
of 129 bytes removes a packing pass during setup. The largest table
still contains 1,073,280 mask bytes. The batch loop needs one expanded
8,256-byte chunk at a time. Fold the resulting 128 byte parities with
native integer shifts, then use the low bit of every byte in wire order.

On an M2 with Perl 5.44.0, isolated warmed GHASH at 4,097 bytes took
about 48–51 µs instead of 63 µs. At 16,385 bytes it took about
174–189 µs instead of 218 µs. Expanding all chunks into an array had
similar speed but needed over 500 KiB of temporary strings.

Added independent test cases crossing chunk and table boundaries.
Both Perl 5.24.4 and 5.44.0 matched Node.js seal and open for all 16,625
lengths and 1,024 mixed-key records and rejected all 4,096 mutations.
The i686 QEMU run and both threaded Perls passed 298 AES, record and
X25519 assertions. The macOS offline suite passed 1,037 assertions on
stock HTTP::Tiny and 1,080 with the fork on Perl 5.44.0.

## 2026-12-29 — Eight short AES records, smaller initial GHASH tables and EC carries

Compared with 7821918 on an M4 using Perl 5.44.0 and the HTTP::Tiny
fork at 6944537. These are medians of nine verified 10 MiB file
downloads per case (`download 9 --file`, loopback, TLS_AES_128_GCM_SHA256).
Each run discarded a warm-up. The last column uses the SSL client in
the same run as the updated Perl client. Times are milliseconds.

| Server write | Connection | Before | After | IO::Socket::SSL |
|---|---|---:|---:|---:|
| 4 KiB | New | 364.21 | 314.23 | 20.67 |
| 4 KiB | Reused | 323.68 | 276.23 | 18.68 |
| 16 KiB | New | 291.48 | 288.74 | 13.24 |
| 16 KiB | Reused | 251.98 | 250.66 | 11.61 |

The throughput gain was 17% for reused 4 KiB writes. The difference at
16 KiB was within run-to-run variation. The benchmark process peaked
at 81.25 MiB before and 79.28 MiB after. Those peaks include HTTP
clients and verification buffers. The larger layouts do cost memory
per active key. In a separate test retaining 16 AES-128 readers after
two groups of eight 4 KiB records each, median peak RSS across five
processes rose from 27.86 to 32.39 MiB (about 290 KiB per reader).

* About 98% of records already arrived in groups of four in the original
  loopback tests. Timers around AES rounds, conversion back to bytes and
  GHASH accounted for most of the time. Reordering ShiftRows, reusing
  string temporaries and changing the output transpose did not yield a
  reproducible win. A buffer offset microbenchmark saved less than
  0.01 ms per 10 MiB. Keep the existing nonblocking 128 KiB read limit.
* Use eight records only when all eight matching headers and bodies are
  already present and the low sequence word will not wrap. Keep separate
  authentication checks and replay control records in order. Sixteen
  records improved M4 times slightly over eight but used more memory
  and did not improve the arm64 Linux trial. Wider batches for 16 KiB
  records also increased peak RSS without a consistent benefit.
* Keep the existing GHASH tile dimensions. For large inputs a 24-block
  starting table cuts the cumulative cost of the first four GHASH calls
  from 2.67 to 0.60 ms at 4 KiB and from 6.95 to 1.52 ms at 16 KiB.
  Building the largest tables is deferred until at least the ninth
  input over 384 padded bytes. The maximum table size is unchanged.
* On 64-bit integer builds with arithmetic right shifts, propagate
  signed EC carries with shifts and masks. Traverse limbs directly
  during multiplication. Seven-sample median ECDSA verification times
  with parsed keys fell from 143 to 111 ms for P-256 and from 360 to
  275 ms for P-384. The RSA loop variants did not help. The fixture
  above uses RSA and X25519 so it does not measure the EC improvement.

With `https 5 sizes`, fresh 1 and 16 KiB GETs took 35.02 and 36.57 ms
with AES-128-GCM versus 34.13 and 36.35 ms with ChaCha20-Poly1305.
At 100 KiB the times were 41.09 and 46.80 ms. Reused 1 MiB GETs took
28.76 and 124.44 ms. Keep the existing short-request preference for
now. The server chooses the suite before the response size is known.

On arm64 Linux, five-sample medians for reused file downloads fell
from 397 to 358 ms at 4 KiB and from 320 to 313 ms at 16 KiB. The
x86-64 VM slowed down during the comparison, including an eightfold
change in the IO::Socket::SSL control. Exclude that run from speedup
estimates.

Offline suites passed on macOS Perl 5.24 through 5.44 (all eleven
stable series) and on Linux arm64 and x86-64. The i386 Debian Perl
5.40.1 build passed 499 checks in seven files. It has 32-bit pointers
and 64-bit integers. The EC fallback was also exercised separately
by disabling WIDE in a temporary copy. Public network tests were off.

Both Perl 5.24.4 and 5.44.0 matched Node.js for all 16,625 lengths
and 1,024 mixed-key records, rejecting 4,096 mutations each. A separate
Node.js sender supplied eight equal records for every payload length
from 1,024 through 4,096 bytes for both AES suites. All 49,168 records
opened in order, including across a sequence carry.

## 2026-12-29 — Prefer AES-128-GCM

Offer AES-128-GCM, ChaCha20-Poly1305 and AES-256-GCM in that order.
The throughput advantage on downloads outweighs the small difference
on fresh short GETs for this client. The server still selects the suite.

On the M4 with Perl 5.44.0, repeat the 10 MiB file benchmark with the
normal three-suite ClientHello instead of the single-suite override.
The Go fixture selected ChaCha20 before and AES-128-GCM after the change.
Median times in milliseconds (five samples before, nine after) were:

| Server writes | Connection | Before | After | IO::Socket::SSL (AES-128-GCM) |
|---|---|---:|---:|---:|
| 4 KiB | New | 1284.86 | 307.97 | 21.64 |
| 4 KiB | Reused | 1252.28 | 279.78 | 18.25 |
| 16 KiB | New | 951.54 | 282.69 | 12.74 |
| 16 KiB | Reused | 912.91 | 243.19 | 11.05 |

## 2026-12-29 — Separate AES, GHASH and TLS record batching

Compared with 8ccfa8b on an Apple M4, Perl 5.44.0 (64-bit integers)
and HTTP::Tiny 6944537. Alternate the order of the two builds between
pairs. Times below are medians of per-run medians in milliseconds.

The record reader now asks the suite for a batch limit and a per-record
opener. Check the inner type before opening the next record so a
KeyUpdate can stop the batch. The low-word sequence check now tests the
actual batch width, allowing a pair when four records would wrap.
GHASH table selection keeps the same thresholds. Regenerate the unrolled
X25519 products with `perl develop/generate-x25519.pl` and check them with
`prove -l xt/generated-x25519.t`.

Warmed AES-128-GCM (`batches 21`, ten pairs). Four 4 KiB records took
about 1.5% longer in aggregate and were slower in every pair. Keep the
separation for readability. Other batch medians differed by at most 0.5%.

| Payload | Records | Before | After |
|---|---:|---:|---:|
| 4 KiB | 1 | 0.1694 | 0.1699 |
| 4 KiB | 2 | 0.2596 | 0.2606 |
| 4 KiB | 4 | 0.4654 | 0.4722 |
| 4 KiB | 8 | 0.8098 | 0.8125 |
| 16 KiB | 1 | 0.4422 | 0.4402 |
| 16 KiB | 2 | 0.7688 | 0.7686 |
| 16 KiB | 4 | 1.4656 | 1.4674 |

In five pairs of `records 15`, mixed AES open took 0.8326 vs 0.8264 ms.
X25519 public key generation with a fixed input took 7.69 vs 7.56 ms
(five pairs, 14 samples of five calls per process after warm-up).

Verified 10 MiB loopback file downloads with AES-128-GCM
(`download 9 --file`, five pairs, same prebuilt Go fixture).

| Server writes | Connection | Before | After |
|---|---|---:|---:|
| 4 KiB | New | 319.48 | 316.20 |
| 4 KiB | Reused | 279.55 | 282.54 |
| 16 KiB | New | 286.74 | 285.54 |
| 16 KiB | Reused | 244.33 | 248.28 |

Reused 16 KiB downloads took longer in all five pairs (0.4% to 4.4%).
For the other three cases the direction varied between pairs.

## 2026-12-29 — Optional native images for a single HTTPS script

The [build and benchmark notes](native.md) describe the four-target script,
the startup tradeoff and the compatibility gate. The checkout still works
without a compiler or generated files. HTTP::Tiny needed no changes.
The integration checks used the fork at `6944537`.

### Implementation and checks

* A reverse-bytes image exercises the same XSUB bridge as the TLS image.
  It tests binary data, repeated and nested calls, exceptions, cloned
  interpreters, operation mismatch and cleanup. A worker that loaded a
  Linux memfd could exit while the dynamic linker retained its fd pathname.
  A later load in the main interpreter then picked up the wrong image.
  We now retain each mapping and its fd even on a symbol lookup error.
  Worker interpreters use unique temporary files. Operation names are
  part of the exported symbols.
* Linux tests confirmed anonymous executable mappings, the file fallback
  and failed initialization with read-only, `noexec` and unsafe non-sticky
  `/tmp` mounts in private mount namespaces. Optional startup kept the
  Perl path available, explicit setup failed, and no image remained on disk.
  On macOS, `dlopen` of the newly written file accounts for much of the
  extra startup time. A persistent executable cache would introduce
  additional trust and cleanup requirements.
* The TLS image uses [BearSSL and a small sse2neon adaptation](../native/crypto/README.md).
  The build checked final imports with Apple Clang 21 and GCC 15.3.
  Assembly inspection on the four targets showed full-tag comparisons
  and retained scratch-buffer clearing in these builds. The freestanding
  build disables compiler stack protection to avoid runtime imports.
  Neither test vectors nor inspection of these particular binaries
  guarantees timing safety. The Perl bridge, C adapters, assembly and
  data lifetimes still need independent review.
* On macOS arm64 one bundle worked on all eleven stable Perl series
  from 5.24 to 5.44 with and without threads, and on system Perl 5.34.1.
  Both tinyenv endpoint versions passed the full offline suite, including
  the HTTP fork and native tests. Public GitHub and Google requests and
  redirect verification passed separately with native acceleration enabled.
* Linux arm64 Perl 5.42.3 and amd64 Perl 5.40.1 ran the native suite.
  The same glibc-built images also worked on Alpine musl Perl 5.40.4
  on both architectures. The amd64 Alpine run used Apple container
  emulation. Google Compute Engine provided the native amd64 run.
  A prebuilt Go server allowed standalone HTTPS checks on guests
  without Go. The script ran in an empty directory with only Perl core
  on the module path and no programs on PATH.
* A fresh checkout built and tested a host-only script. An archive made
  with `git archive` passed the Perl-only tests without generated files.
  The archive skipped the Go loopback fixture, which lives in the checkout.
* The manual `native_bundle` CI option combines the four runners' images.
  It checks the digest and HTTPS behavior of a single script across all
  targets, including Intel macOS. Ordinary pushes still test host builds.
  The generated header identifies the experimental client and credits
  the bundled modules. These comments add 344 bytes to the timed example.
* Development-only comparisons used Node.js to check sealing, opening
  and modified tags for every plaintext length from 0 through 16,385
  in all three suites, including both AES paths. Go provided independent
  X25519 and AES-GCM examples. C adapter checks included ASan and UBSan
  on arm64, and tests with individual x86 feature bits disabled under QEMU.
  The permanent tests include RFC 7748 and 8448 vectors, key updates,
  invalid inputs, failed verification and authenticated loopback transfers.

### Size and follow-up

Keep `-O3` for record operations. A trial with `-Os` reduced image size
but increased native AES-128-GCM open time for 640 full records on
macOS arm64 from about 4 to 14 ms. X25519 uses `-Os` because it runs
during key exchange and its smaller build added about 16 KiB across
the four compressed, encoded images.

A separate BearSSL P-256 ECDH prototype retained the Perl checks on
scalars and points. It passed the RFC 5903 example on macOS arm64
and both Linux CPUs. It saved about 250 ms on this Mac when a server
requested a P-256 share, but added 41,554 encoded bytes for four targets
and required an extra copy routine on Linux arm64. Only a P-256
HelloRetryRequest benefits. Keep this path in Perl until actual
connection profiles justify the extra code. ECDSA verification was
outside this experiment.

Before distributing executable images, review the ABI and platform gates,
reproduce builds from pinned sources and establish artifact verification
for the whole script. For further performance work, profile short-lived
downloads separately from batches of requests on a single connection.

## 2026-12-29 — Check in the four native TLS images

The original image module was generated
from the native sources at `2983a52` with Apple Clang 21.0.0 on macOS and
GCC 15.3.0 on Linux. Rebuilding both architectures on each OS reproduced
all four previously tested TLS binaries byte for byte. The [integrity
test](../xt/embedded-images.t) checks the target list and the SHA-256
digest of each decoded image without loading machine code.

Keep the separate zlib streams and Base64 in one module. With an outer
gzip layer the smallest raw binary prototype saved about 5 KiB and needed
a custom loader. Only the selected image needs decoding. The normal Perl
path keeps the images unloaded. Use `--use-build` to test a local rebuild
without changing the default four-target script. The reverse operation
remains a test fixture.

Perl 5.24 and 5.44 passed the offline suites on macOS arm64. The same
packed script passed verified loopback requests on Linux arm64. The first
manual bundle run had passed the digest and startup checks on both Mac
runners but lacked Go for the HTTPS fixture. The native jobs now set up Go
on macOS and exercise both the checked-in images and fresh builds.

Anchor the archive exclusion for `/native/` at the repository root. With
`core.ignorecase=true`, the old pattern also removed the Perl modules in
`lib/Perl/Pure/TLS/Native/`. Both values of `core.ignorecase` now produce
the same distribution files, including the four images.

## 2026-12-29 — Try native acceleration on the first connection

The [client](../lib/Perl/Standalone/TLS/Client.pm) now selects its backend before
generating the initial X25519 share. The interpreter remembers a failed
probe. Explicit `enable` and `try_enable` can retry it. Calling `disable`
before the first connection avoids loading the images entirely. Once a
handshake starts, the client keeps its own choice through ServerHello,
record processing and KeyUpdate. The benchmarks explicitly select Perl
for the baseline.

The offline suites passed on macOS arm64 with Perl 5.24 and 5.44 and on
Linux arm64 with Perl 5.42. The [backend selection test](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/xt/native-client.t)
also passed on threaded and non-threaded builds of each stable Perl series
from 5.24 to 5.44 on macOS arm64. A loopback HTTP::Tiny check opened three
connections in turn with automatic selection, `disable` and `enable`.
The first two connections also served requests after the setting changed
without switching their backend. The gzip-wrapped script passed the
standalone tests on all three Perls. Continue checking the bridge on
new Perl releases before expanding the ABI gate.

## 2026-12-29 — Load TLS libraries through Perl::Pure::Native

Replaced the private bridge and Linux loader with the optional
[Perl::Pure::Native runtime](https://github.com/skaji/perl-standalone-native/tree/e05d7346c259d7e80144dc42b84b44852ab9c1f5).
Without it the first connection uses Perl. Explicit activation still
reports the error and can retry. The fatpacked client includes the runtime
and requires no CPAN installation on the target machine.

The four TLS libraries now export only `pptls_transform`. A full record
requires 16,401 output bytes including the inner type and tag. The C entry
point rejects an undersized bridge during the startup self-test. The
[build](build-native.pl) keeps the per-source compiler flags. The
[packaging step](embed-native.pl) passes all four files to
`perl-pure-native --image` and appends the two license notices.
Apple Clang 21.0.0 and GCC 15.3.0 reproduced both architectures on their
respective platforms. The checked-in images match the decoded CLI output.

The offline suites passed with Perl 5.24, 5.34 and 5.44 on macOS arm64
and 5.42 on Linux arm64. The bridge, client and record tests also passed
on threaded and non-threaded builds of each stable series from 5.24
through 5.44 on macOS arm64. The same standalone script ran on both
systems. The [measurements](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/develop/native.md#measurements) compare it with
the integrated bridge at `1375d5e`. The 10 MiB download times were within
2% of each other. On macOS a second library load added about 25 ms at
startup. Recheck short-lived clients when changing the loader or packer.

## 2026-12-29 — Add Windows amd64 to the native TLS images

The [Windows DLL](../lib/Perl/Standalone/TLS/Native/Images/windows_amd64.pm) uses the same
`pptls_transform` entry point and the existing Perl::Pure::Native Windows
bridge. Strawberry Perl still supplies Win32::API for entropy and Mozilla::CA
for trust roots. No compiler or extra cryptographic library is needed on
the client.

Cross-built the 47,616-byte DLL with MinGW-w64 GCC 16-posix and binutils
2.47 on Linux arm64. The linker omits the timestamp and uses a fixed
preferred base so temporary build paths do not affect the output. Runtime
relocation remains enabled. Two builds produced identical bytes. The
[packaging script](embed-native.pl) preserved all four Unix images and
both license notices.

The checked-in DLL passed the native tests on 64-bit Strawberry Perl
[5.24.4](https://github.com/skaji/perl-standalone-tls/actions/runs/52499226975/job/162416558515)
and [5.42.0](https://github.com/skaji/perl-standalone-tls/actions/runs/52499226975/job/162416558686).
The latter also rebuilt the DLL with MinGW-w64 GCC 15.2.0 and tested
that build. The standalone tests cover verified loopback HTTPS, required
and automatic native mode, fallback on an unsupported Perl ABI and cleanup
of temporary files. The [Windows measurements](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/develop/native.md#windows-amd64)
use the same five-target script packed on Linux and macOS. Test future
updates with both compilers and rerun the five-target bundle workflow
when changing the image format.

## 2026-12-29 — Require native record protection and X25519

The five [bundled libraries](native.md) now cover all supported targets.
Removed the parallel Perl implementations of AES-GCM, ChaCha20-Poly1305
and X25519, along with their generators, dispatch switches and batch
processing. Perl::Pure::Native is a runtime dependency. The first
connection must pass the startup checks before sending ClientHello.
The protocol, certificate checks and P-256 key exchange remain in Perl.

The [record checker](check-aead.pl) matched Node.js at every input length
from 0 through 16,385 for all three suites. The offline tests use fixed
expectations, including full records, key changes and the 1,000-step
RFC 7748 vector. The [Linux experiment](https://github.com/skaji/github-actions-playground/actions/runs/52502484892)
also passed with kTLS receive, rekeying and Unix workers.

The offline suites passed on macOS arm64 with Perl 5.24, 5.34 and 5.44
and on Linux arm64 with Perl 5.42. Focused handshake and record tests
passed on threaded and non-threaded macOS builds of each stable series
from 5.24 through 5.44. [CI](https://github.com/skaji/perl-standalone-tls/actions/runs/52502360247)
also verified Linux amd64 and arm64, Intel macOS and Strawberry Perl
5.24.4 and 5.42.0 on Windows amd64. Local installations from the
archives worked with both cpm static install and Module::Build::Tiny.

The standalone client shrank by 58,764 bytes with all five targets
included. See [startup and size](native.md#measurements) and the
[download benchmark](../README.md#performance). A fresh process still
pays for two library loads. Include this cost when evaluating small
transfers and repeat the standalone tests when changing the loader.

## 2026-12-29 — Install Perl::Pure::Native from CPAN

CI and the development instructions now use cpm to install the runtime
dependencies declared in `META.json`. The first CPAN release
provides both the loader and the CLI. The HTTP::Tiny fork still supplies
the `SSL_backend` option.

The offline TLS and HTTP::Tiny suites passed with the checked-in images
on macOS arm64 (Perl 5.24, 5.34 and 5.44) and Linux arm64 (Perl 5.42).
The TLS suite also passed with rebuilt host images. Packaging all five
existing binaries with the CPAN CLI reproduced `Images.pm` byte for byte.
Installing the TLS archive into an empty prefix fetched Native
from CPAN. Repeat the packaging check when updating the CLI or images.

## 2026-12-29 — Rename the client to Perl::Standalone::TLS

The distribution now requires Perl::Standalone::Native.
Select `Perl::Standalone::TLS` in the HTTP::Tiny fork at `47e7386`.
The integration tests use `STANDALONE_TLS_FIXTURE` and `STANDALONE_TLS_LIVE`.
Earlier entries retain the names used at the time.

Both offline suites passed on macOS arm64 with Perl 5.24.4 and 5.44.0.
The new CLI reproduced the renamed image module from all five existing
libraries. Run the cross-platform CI jobs once the fork commit is available.

## 2026-12-30 — Move the TLS client to rustls and AWS-LC

The [Rust library](../native/src/lib.rs) now delegates the handshake,
certificate and hostname verification, record processing, key schedule
and cryptography to rustls 0.23.49, rustls-webpki 0.103.17 and AWS-LC
through aws-lc-rs 1.20.0. The last Perl implementation is at `9ae40d3`.
Removing the old implementation also removes a second verification
policy and the need to maintain our own cryptographic code. The Perl
socket API, explicit PEM bundles, deadlines and HTTP::Tiny integration
remain. Perl::Standalone::Native 0.2.0 already supports the two byte
strings needed by the adapter.

TLS 1.3 and the three existing AEAD suites remain enabled. The client
offers X25519 first and supports P-256 and P-384 on HelloRetryRequest.
Verification is mandatory. The [certificate policy](native.md#certificate-policy)
now follows webpki, including differences in the handling of Key Usage,
TLS Feature and unused peer certificates. General revocation checking
remains outside this profile. No traffic keys pass into Perl. The
integration still needs an independent review, particularly of the
native loader, handle lifetime and handling of application plaintext.

### Size and platform costs

The embedded column counts the complete compressed, Base64-encoded
`.pm` file in Git. The raw column measures the shared library after
decoding. The previous column uses the same module paths at `9ae40d3`.

| Target | Previous .pm (bytes) | Raw (bytes) | Embedded .pm (bytes) | Embedded MiB |
| --- | ---: | ---: | ---: | ---: |
| darwin_amd64 | 45,083 | 1,757,168 | 1,169,536 | 1.115 |
| darwin_arm64 | 40,349 | 1,405,136 | 1,005,003 | 0.958 |
| linux_amd64 | 54,941 | 2,028,632 | 1,255,049 | 1.197 |
| linux_arm64 | 54,394 | 1,619,552 | 1,078,431 | 1.028 |
| windows_amd64 | 52,075 | 1,678,336 | 1,057,021 | 1.008 |

Only macOS arm64 fits the one MiB goal. Keep the full verifier, platform
support, unwinding at the FFI boundary and existing Perl loader. The
default five-target script grew from 439,589 to 5,732,577 bytes, including
the bridge modules, application and third-party notices. Selecting only
macOS arm64 reduces it to 1,156,465 bytes. Only the host libraries are
decompressed. See [benchmarks](benchmarks.md) for the startup, memory
and transfer costs.

The [Linux builds](linux.md) use glibc with a maximum required symbol
version of GLIBC_2.17. The supported baseline is glibc 2.26. We tested
both on glibc 2.24 with Debian 9.13 Perl 5.24.1, using QEMU for amd64.
There is no musl image. The [Windows build](windows.md) uses MinGW-w64.
The macOS builds use deployment target 11.0. With the same reference
toolchains, independent build directories yielded identical library bytes
for all five targets. See [build and verification](native.md#build-and-verify)
for the procedure and [digests](images.sha256).

### Verification

The [five-target script](https://github.com/skaji/perl-standalone-tls/actions/runs/52742423800)
passed startup, verified HTTPS and negative certificate tests on both
Linux architectures, Intel macOS and Windows amd64. The same script
passed locally with system Perl on macOS arm64. The module and HTTP
integration tests also ran locally with Perl 5.24.4 and 5.44.0, including
threaded builds. The live tests covered GitHub and Google. Local tests
now exercise both retry groups, IP subject alternative names without SNI,
rejection of TLS 1.2 and incompatible ALPN, and a split record header.

For future releases, rebuild from the lockfile and inspect changes to the
verification policy and required runtime symbols. Run the offline suite,
the HTTP::Tiny fork's tests and the single-script matrix before publishing.
