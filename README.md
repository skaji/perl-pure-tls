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
check CRLs or OCSP.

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

The client offers TLS 1.3 only, with HTTP/1.1 ALPN and SNI for DNS names.
Use `$tls->cipher_suite` on a connected socket wrapper to inspect the
negotiated suite.

| Feature | Support |
| --- | --- |
| Cipher suites in preference order | `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` |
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
Some otherwise valid sites will fail to connect. There is no automatic fallback to another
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
