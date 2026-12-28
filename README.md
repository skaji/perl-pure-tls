# Perl::Pure::TLS

An experimental TLS 1.3 client for HTTP/1.1. It runs on Perl 5.24 or newer
with a PEM bundle of trusted CA certificates.

- Unix uses only Perl core modules, including core XS modules, and reads
  random bytes from `/dev/urandom`.
- Windows uses Strawberry Perl's bundled `Win32::API` to call
  [BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom).
  The default root bundle comes from `Mozilla::CA`. The client does not read
  the Windows certificate store.

**For experiments only.** The implementation has not had an independent
security audit. It cannot guarantee constant-time execution and does not
check certificate revocation.

## Try it with HTTP::Tiny

Use the [HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny) that adds
`SSL_backend`. An unmodified HTTP::Tiny may silently ignore this option.
Check for the accessor before making a request.

From the root of this checkout, set `HTTP_TINY` to the fork's directory.

```sh
HTTP_TINY=../HTTP-Tiny
perl -Ilib -I"$HTTP_TINY/lib" -MHTTP::Tiny -e '
    die "Need the HTTP::Tiny fork" unless HTTP::Tiny->can("SSL_backend");
    my $http = HTTP::Tiny->new(
        SSL_backend => "Perl::Pure::TLS",
        verify_SSL => 1,
        max_redirect => 0,
    );
    for my $host (qw(github.com google.com)) {
        my $r = $http->get("https://$host/");
        die $r->{content} if $r->{status} == 599;
        print "$host $r->{status} $r->{reason}\n";
    }
'
```

On Windows, run the same check in PowerShell from this checkout with the
fork in a sibling directory. This invokes the live test and follows the
Google redirect separately.

```powershell
$previous = $env:PURE_TLS_LIVE
try {
    $env:PURE_TLS_LIVE = '1'
    prove -I../HTTP-Tiny/lib -lv xt/live.t
} finally {
    $env:PURE_TLS_LIVE = $previous
}
```

The fork keeps its existing IO::Socket::SSL default. The opt-in backend
requires verification and accepts only `SSL_ca_file` in `SSL_options`.
To choose a bundle, set `SSL_options => { SSL_ca_file => $file }` or
`SSL_CERT_FILE`. Otherwise the client uses `Mozilla::CA` on Windows or
checks common Unix system paths. Use a current bundle, especially with an
older Perl distribution.

See [the module documentation](lib/Perl/Pure/TLS.pm) for direct use with a
connected TCP socket. The client verifies the original URL host, including
when the TCP connection goes through an HTTP CONNECT proxy.

## Supported profile

- TLS 1.3 with X25519, TLS_AES_128_GCM_SHA256 and RSA-PSS/SHA-256
  CertificateVerify. SNI for DNS names and HTTP/1.1 ALPN.
- X.509 v3 RSA keys from 2048 to 4096 bits, PKCS#1 v1.5 issuer signatures
  with SHA-256 or SHA-384, DNS and IP subject alternative names. The client
  checks the path to a local trust anchor, validity periods, CA and path
  length constraints, key usages, supported name constraints and signatures.
- Partial reads and writes, connection reuse, peer KeyUpdate and close_notify.
  Session tickets are parsed and discarded.

TLS 1.2, ECDSA, P-256 key exchange, HelloRetryRequest, client certificates,
resumption, 0-RTT and HTTP/2 are outside this profile. Some otherwise valid
sites will fail to connect. There is no automatic fallback to another
implementation or to unverified HTTPS.

## Tests

```sh
prove -lr t
prove -I"$HTTP_TINY/lib" -lr t xt
PURE_TLS_LIVE=1 prove -I"$HTTP_TINY/lib" -lv xt/live.t
```

Of these three commands, only the last contacts public sites. The loopback tests use Go 1.18+
when available in a source checkout. The published test vectors and
certificate fixtures run without Go. See the [development notes](develop/README.md)
for protocol details, test coverage, limitations and reproduction commands.
