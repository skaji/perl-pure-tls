# Perl::Standalone::TLS

Perl::Standalone::TLS is an experimental TLS 1.3 client for Perl. You can make
verified HTTP/1.1 requests with a fork of HTTP::Tiny or wrap a connected
TCP socket yourself. The client ships precompiled code for AES-GCM,
ChaCha20-Poly1305, X25519 and P-256 key exchange, ECDSA verification
and RSA public-key operations.
It runs without a compiler, OpenSSL, IO::Socket::SSL or Net::SSLeay.

**For experiments only.** Do not use this client to protect sensitive data.
It has not had an independent security audit, cannot guarantee constant-time
execution and does not check certificate revocation via CRLs or OCSP.

## Requirements

You need a compatible 64-bit Perl 5.24 or later,
[Perl::Standalone::Native](https://metacpan.org/pod/Perl::Standalone::Native) v0.1.2
or later and a current PEM bundle of trusted root certificates.

- On **Linux and macOS** (amd64 or arm64), the client reads random bytes
  from `/dev/urandom` and looks for a system CA bundle.
- On **Windows** (amd64), use 64-bit Strawberry Perl. It includes
  `Win32::API` for [BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom)
  and `Mozilla::CA` for trusted roots. The client does not use the Windows
  certificate store.

The first connection loads the [bundled libraries](develop/native.md#initialization)
and runs self-tests before sending ClientHello. An unsupported platform,
a loading error or a failed self-test stops the connection. Later connections
reuse the tested code. Perl handles the handshake and certificate path validation.

## Try it with HTTP::Tiny

This checkout includes a [copy](lib/HTTP/Tiny.pm) of the
[HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny) with the `SSL_backend`
option. Start in an empty directory with Git and
[cpm](https://metacpan.org/pod/cpm) on your PATH. These commands work
in a Unix shell or PowerShell. cpm reads `META.json` and installs
Perl::Standalone::Native from CPAN into `native-build/deps`.

```sh
git clone https://github.com/skaji/perl-standalone-tls.git
cd perl-standalone-tls
cpm install -L native-build/deps --top-level-phase runtime
perl -Ilib -Inative-build/deps/lib/perl5 eg/get.pl
```

The [example](eg/get.pl) sends an HTTPS GET request to each host and
prints the response status. A successful run can look like this.

```text
github.com 200 OK
www.google.com 200 OK
```

## Use it in a program

Keep the same `-I` options if you installed the dependencies locally.
The fork defaults to IO::Socket::SSL, so select Perl::Standalone::TLS explicitly.
Check for `SSL_backend` first because the HTTP::Tiny bundled with Perl may
silently ignore an unknown option.

```perl
use HTTP::Tiny;

die "Need the skaji/HTTP-Tiny fork\n" unless HTTP::Tiny->can('SSL_backend');

my $http = HTTP::Tiny->new(
    SSL_backend => 'Perl::Standalone::TLS',
    verify_SSL  => 1,
);
my $res = $http->get('https://github.com/');
die $res->{content} if $res->{status} == 599;
print "$res->{status} $res->{reason}\n";
```

HTTP::Tiny reports connection and certificate errors with status `599`
and puts the error message in `$res->{content}`.

Server verification is mandatory. To choose a CA bundle, pass
`SSL_options => { SSL_ca_file => $file }` to `new`. This is the only
supported `SSL_options` entry. The client checks the explicit file first,
then the `SSL_CERT_FILE` environment variable, then the platform default.
An unreadable configured file is an error.

To use TLS without HTTP::Tiny, pass a connected TCP socket and the original
hostname to `Perl::Standalone::TLS->connect`. The caller owns the socket and must
close it. See the [socket example and API](lib/Perl/Standalone/TLS.pm#L190) or
run `perldoc -F lib/Perl/Standalone/TLS.pm` from the perl-standalone-tls checkout.

## Supported profile

The client offers TLS 1.3 only, with HTTP/1.1 ALPN and SNI for DNS names.
Use `$tls->cipher_suite` on a connected socket wrapper to inspect the
negotiated suite.

| Feature | Support |
| --- | --- |
| Cipher suites in preference order | `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_256_GCM_SHA384` |
| Key exchange | X25519 initially, P-256 on HelloRetryRequest. Supports retries with cookies. |
| Server CertificateVerify | ECDSA P-256 with SHA-256, ECDSA P-384 with SHA-384, RSA-PSS with SHA-256, SHA-384 or SHA-512 |
| X.509 public keys | Uncompressed P-256 and P-384, RSA (`rsaEncryption`) from 2048 to 4096 bits |
| X.509 issuer signatures | ECDSA with SHA-256 or SHA-384, RSA-PSS and RSA PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512 |
| Connection handling | Partial I/O, connection reuse, KeyUpdate in both directions and close_notify |

The client verifies DNS and IP subject alternative names, the path to a
local trust anchor, validity periods, CA and path length constraints, key
usages, supported name constraints and signatures. A chain may mix RSA
and EC keys. The module rejects the eight compromised eMudhra intermediate
public keys [blocked by Go](https://github.com/golang/go/blob/7f86f957633ee31a1c17a1eb8452ca7a3d9bc141/src/crypto/x509/verify.go#L1417-L1426).
This built-in list uses SHA-256 of the DER SubjectPublicKeyInfo. It is
updated with module releases. A PEM bundle alone does not include the
individual distrust decisions of browsers and operating systems.

A server may request an optional client certificate. The client replies
with an empty certificate list. Servers that require client authentication
cannot be used. TLS 1.2, resumption, 0-RTT and HTTP/2 are outside this profile.
Some otherwise valid sites will fail to connect. The client never retries
a failed authentication with another backend or disables verification.

## Performance

On an Apple M2, downloading 10 MiB took **1.3–1.5 times as long** as
IO::Socket::SSL on both new and reused connections. New connections
include the TLS handshake and RSA certificate verification.

| Server writes | Connection | IO::Socket::SSL | Perl::Standalone::TLS |
| --- | --- | ---: | ---: |
| 4 KiB | New | 26.00 ms | 33.26 ms (1.28×) |
| 4 KiB | Reused | 22.46 ms | 30.23 ms (1.35×) |
| 16 KiB | New | 16.75 ms | 24.67 ms (1.47×) |
| 16 KiB | Reused | 14.39 ms | 21.37 ms (1.49×) |

Each time is the median of 27 [loopback downloads](develop/README.md#benchmark-tls-records-and-https)
to a temporary file on macOS with Perl 5.44.0, AES-128-GCM and
IO::Socket::SSL 2.100 as the reference. All timings exclude
[one-time initialization](develop/native.md#measurements), which can
dominate a single small request.

## Tests

After the quick start, run `prove -Inative-build/deps/lib/perl5 -lr t` from
the perl-standalone-tls checkout. If Perl::Standalone::Native is already on Perl's
search path, `prove -lr t` is enough. These tests
stay offline and work without the HTTP::Tiny fork. With Go 1.18 or later
on your PATH, they also start a temporary HTTPS server on the loopback
interface. The test vectors and certificate fixtures run without Go.

See the [development notes](develop/README.md#reproduce-the-integration-tests)
for HTTP::Tiny integration tests and opt-in public HTTPS checks.

## License

- The portions of BearSSL and sse2neon under [native/](native/), including
  their compiled code in [Images.pm](lib/Perl/Standalone/TLS/Native/Images.pm),
  are licensed under the MIT License. See the notices for
  [BearSSL](native/crypto/bearssl/LICENSE) and
  [sse2neon](native/crypto/sse2neon/LICENSE).
- [lib/HTTP/Tiny.pm](lib/HTTP/Tiny.pm) comes from the
  [HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny/blob/47e738623405bdddb138c99bb0db8455d317bd23/dist.ini),
  copyright Christian Hansen, distributed under the same terms as Perl 5.

All other original work in this repository is available under the same
terms as Perl 5, as described in [LICENSE](LICENSE).
