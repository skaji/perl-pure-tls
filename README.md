# Perl::Pure::TLS

Perl::Pure::TLS is an experimental TLS 1.3 client written in Perl. It lets
you make verified HTTPS requests over HTTP/1.1 without installing OpenSSL,
IO::Socket::SSL or Net::SSLeay. You can use it with a fork of HTTP::Tiny
or wrap a connected TCP socket yourself.

**For experiments only.** Do not use this client to protect sensitive data.
It has not had an independent security audit, cannot guarantee constant-time
execution and does not check certificate revocation via CRLs or OCSP.

## Requirements

You need Perl 5.24 or later and a current PEM file of trusted root
certificates (a CA bundle).

- On Unix the client works with only Perl core modules, including core XS modules.
  It reads random bytes from `/dev/urandom` and looks for a system CA bundle.
- On Windows use Strawberry Perl. The client uses the bundled `Win32::API`
  to call [BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom)
  and reads the CA bundle from `Mozilla::CA`. It does not use the Windows
  certificate store.

## Native acceleration

Install [Perl::Pure::Native](https://github.com/skaji/perl-pure-native)
v0.0.1 or later to use the [bundled native code](develop/native.md) for
AES-GCM, ChaCha20-Poly1305 and X25519 on Linux and macOS (amd64 and arm64)
or with 64-bit Strawberry Perl on Windows (amd64).
The first connection tries this backend automatically. If the module is
absent, loading fails or a startup self-test fails, the client uses Perl.
The choice is made once per interpreter. Linux tries an anonymous memory
file first. macOS and the Linux fallback use a temporary file under `/tmp`.
On Windows the loader writes the bridge and TLS DLLs to temporary
directories and removes them on normal interpreter shutdown.

To override the default, choose one of these calls before connecting.

```perl
use Perl::Pure::TLS::Native;
Perl::Pure::TLS::Native->disable;  # Skip native initialization and use Perl
# Perl::Pure::TLS::Native->enable; # Require native support or die
```

`try_enable` lets you probe early or retry explicitly and returns true on
success. Changes affect new connections only, including when using the
HTTP::Tiny fork. Reusing a connection keeps its original backend.

## Try it with HTTP::Tiny

The [HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny) adds the
`SSL_backend` option. Start in an empty directory and run these commands
in a Unix shell or PowerShell. The two `-I` options load the checkouts
for this command only. Neither module needs to be installed.

```sh
git clone https://github.com/skaji/perl-pure-tls.git
git clone https://github.com/skaji/HTTP-Tiny.git
perl -Iperl-pure-tls/lib -IHTTP-Tiny/lib perl-pure-tls/eg/get.pl
```

The [example](eg/get.pl) sends an HTTPS GET request to each host and
prints the response status. A successful run can look like this.

```text
github.com 200 OK
www.google.com 200 OK
```

## Use it in a program

Keep both `lib` directories on Perl's search path, as in the example above.
The fork defaults to IO::Socket::SSL, so select Perl::Pure::TLS explicitly.
Check for `SSL_backend` first because the HTTP::Tiny bundled with Perl may
silently ignore an unknown option.

```perl
use HTTP::Tiny;

die "Need the skaji/HTTP-Tiny fork\n" unless HTTP::Tiny->can('SSL_backend');

my $http = HTTP::Tiny->new(
    SSL_backend => 'Perl::Pure::TLS',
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
hostname to `Perl::Pure::TLS->connect`. The caller owns the socket and must
close it. See the [socket example and API](lib/Perl/Pure/TLS.pm#L180) or
run `perldoc -F lib/Perl/Pure/TLS.pm` from the perl-pure-tls checkout.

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

This project explores how far Perl alone can take a TLS 1.3 client.
Speed is not a primary goal.

With [native acceleration](#native-acceleration), Perl::Pure::TLS took
**1.5–1.6 times as long** as IO::Socket::SSL to download a 10 MiB file over
HTTPS on a reused connection and **2.3–2.8 times as long** on a new one.
The pure Perl fallback took **16–22 times as long**.

| Server writes | Connection | IO::Socket::SSL | Native | Pure Perl |
| --- | --- | ---: | ---: | ---: |
| 4 KiB | New | 25.86 ms | 60.64 ms (2.3×) | 406.94 ms (15.7×) |
| 4 KiB | Reused | 22.37 ms | 36.56 ms (1.6×) | 364.51 ms (16.3×) |
| 16 KiB | New | 16.60 ms | 46.28 ms (2.8×) | 370.63 ms (22.3×) |
| 16 KiB | Reused | 14.51 ms | 21.92 ms (1.5×) | 315.23 ms (21.7×) |

Each time is the median of 27 [loopback downloads](develop/README.md#benchmark-aes-gcm)
on an Apple M2 with Perl 5.44.0 and AES-128-GCM. Ratios are relative to
IO::Socket::SSL 2.099. New connections include the TLS handshake and certificate
verification. All timings exclude [one-time native initialization](develop/native.md#measurements),
which can outweigh the savings for a single small request.

## Tests

Run `prove -lr t` from the root of the perl-pure-tls checkout. These tests
stay offline and work without the HTTP::Tiny fork. With Go 1.18 or later
on your PATH, they also start a temporary HTTPS server on the loopback
interface. The test vectors and certificate fixtures run without Go.

See the [development notes](develop/README.md#reproduce-the-integration-tests)
for HTTP::Tiny integration tests and opt-in public HTTPS checks.
