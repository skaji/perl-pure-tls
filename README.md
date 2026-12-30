# Perl::Standalone::TLS

Use a TLS 1.3 client from Perl without installing OpenSSL, a compiler or a
Rust toolchain. The client wraps a connected TCP socket and also works with
the [HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny) in this checkout.
You can [pack a standalone script](develop/native.md#pack-a-script) for one
or more platforms.

[rustls](https://github.com/rustls/rustls) implements the TLS protocol.
It authenticates servers with [rustls-webpki](https://github.com/rustls/webpki)
and uses [AWS-LC](https://github.com/aws/aws-lc) for cryptography. Perl
handles TCP I/O and deadlines. The first connection loads the prebuilt
library for the current platform through
[Perl::Standalone::Native](https://metacpan.org/pod/Perl::Standalone::Native).

**Experimental.** This integration has not had an independent security audit.
Do not use it to protect sensitive data. It requires a trusted, current PEM
root bundle and does not check certificate revocation.

## Requirements

Use a compatible 64-bit Perl 5.24 or later on a supported platform.

| Platform | CPU | Runtime requirements |
| --- | --- | --- |
| Linux | amd64, arm64 | glibc 2.17 or later and a PEM bundle. No musl build. |
| macOS | amd64, arm64 | macOS 11 or later and a PEM bundle. |
| Windows | amd64 | Strawberry Perl with Win32 and Mozilla::CA or an explicit PEM bundle. |

The module checks an explicit CA file first, then `SSL_CERT_FILE`, then
common system PEM locations on Unix or Mozilla::CA on Windows. An unreadable
configured file is an error. The client does not use the Windows certificate
store or macOS Keychain APIs. Keep both the bundle and the client up to date.

## Try it

Use [cpm](https://github.com/skaji/cpm) and Git in a Unix shell or PowerShell.

```sh
git clone https://github.com/skaji/perl-standalone-tls.git
cd perl-standalone-tls
cpm install -L native-build/deps --top-level-phase runtime
perl -Ilib -Inative-build/deps/lib/perl5 eg/get.pl
```

The [example](eg/get.pl) prints the HTTP status for github.com and
www.google.com. To produce a single script with the runtime and all five
platforms, run the following in a Unix shell.

```sh
perl -Inative-build/deps/lib/perl5 develop/fatpack-native.pl >native-build/native-get.pl
perl native-build/native-get.pl --check
perl native-build/native-get.pl https://www.google.com/ >page.html
```

Copy the script to a compatible host with Perl and trusted roots. The
`--check` option loads the local library and runs startup checks offline.
Use repeated `--target` options when packing to reduce the file size.

## Use it in a program

Keep the same `-I` options for a local installation. The fork defaults to
IO::Socket::SSL. Check for the backend option because a standard HTTP::Tiny
may silently ignore it.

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

Server authentication is mandatory. `SSL_options => { SSL_ca_file => $file }`
selects a PEM bundle and is the only supported SSL option. HTTP::Tiny reports
connection and certificate errors with status 599. Authentication failure
never triggers a retry with a different TLS backend.

For direct socket use, see [the module documentation](lib/Perl/Standalone/TLS.pm)
or run `perldoc -F lib/Perl/Standalone/TLS.pm`. The caller owns the socket
and must close it on success or failure.

## TLS profile

- TLS 1.3 only, HTTP/1.1 ALPN, SNI for DNS names and DNS or IP verification.
- AES-128-GCM, ChaCha20-Poly1305 and AES-256-GCM in that preference order.
- X25519 with P-256 and P-384 available on retry.
- Server certificates and handshake signatures follow the pinned rustls
  and webpki versions. See the [migration notes](develop/native.md#certificate-policy).
- Keep-alive, partial reads and writes, key updates and close_notify.
  An unexpected TCP EOF is an error.
- No client credentials, TLS 1.2, session resumption, 0-RTT or HTTP/2.

## Tests and development

Run `prove -Inative-build/deps/lib/perl5 -lr t xt` after installing the
dependencies. The tests stay offline by default. Go 1.18 or later enables
the local HTTPS server tests. See the [development guide](develop/README.md)
for build instructions, the [native interface](develop/native.md) and
[performance measurements](develop/benchmarks.md).

## License

Original project code is available under the same terms as Perl 5.
The bundled libraries include third-party code under the terms in
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES). The
[HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny/blob/47e738623405bdddb138c99bb0db8455d317bd23/dist.ini)
is copyright Christian Hansen and distributed under the same terms as Perl 5.
