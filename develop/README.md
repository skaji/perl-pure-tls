# Perl::Pure::TLS development notes

The goal is to give [HTTP::Tiny](https://github.com/Perl-Toolchain-Gang/HTTP-Tiny)
an optional pure Perl TLS 1.3 client. The first end-to-end test is a verified
HTTP/1.1 GET of `https://github.com/` and `https://google.com/` using that
client. A redirect counts as a response. Test redirect following separately,
with a fresh identity check for each new host.

The first verified GET works with the [HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny).
See the [quick start](../README.md) and the [roadmap](roadmap.md) for the
implemented profile and remaining work.
[Agent workflow](agents.md) explains how the lead coordinates parallel
implementation, independent tests and integration.
[Development log](history.md) records the initial discussion, live observations
and commands for repeating them. Keep future decisions and experiments here
in English. The source archive excludes `develop/`.

## Scope of pure Perl

On Unix, the TLS client must run with only the modules shipped with Perl 5.24.
On native Windows (`MSWin32`), modules bundled with Strawberry Perl are also
allowed. Load `Win32::API` only for Windows entropy and `Mozilla::CA` only
when Windows needs a default root bundle.
Core modules may use XS. Use the APIs available in the bundled versions.
For example, use `Digest::SHA` for hashing and HMAC, `Math::BigInt` for
integer arithmetic, `MIME::Base64` for PEM decoding and `Socket` for networking.
Do not require optional accelerators, custom XS, external commands or a
separately installed TLS library at runtime.

Test dependencies are unrestricted. Keep them separate from runtime
prerequisites. A loopback HTTPS server written in Go and OpenSSL probes can
provide independent interoperability checks.

Prioritize correctness, verification and working HTTP requests. There are no
latency or throughput targets. Use measurements to guide later optimization.

The implementation depends on four external inputs.

| Input | Responsibility |
| --- | --- |
| Entropy | Get secure bytes from the OS for ClientHello and ephemeral secrets. Use `BCryptGenRandom` on Windows. On Unix, read exactly the requested length from `/dev/urandom` or fail. Never fall back to Perl's `rand`. |
| Trust | Accept a caller-supplied PEM bundle of trusted roots. The peer supplies its leaf and usually intermediates. A root sent by the peer gains no trust from being sent. |
| Time and identity | Supply the current time for validity checks and the original URL hostname for SNI and certificate verification. |
| Transport | The caller owns DNS and TCP. The socket wrapper handles deadlines and partial reads and writes. |

Use controlled randomness and time in offline tests. Keep deterministic inputs
out of the normal HTTP client path. The socket wrapper checks an explicit
CA file, then `SSL_CERT_FILE`, then `Mozilla::CA` on Windows or common
system bundle paths on Unix.

## Reproduce the integration tests

Run from the checkout, adjusting the sibling path if needed.

```sh
http=../../Perl-Toolchain-Gang/HTTP-Tiny
prove -I"$http/lib" -lr t xt
PURE_TLS_LIVE=1 prove -I"$http/lib" -lv xt/live.t
tls=$PWD
(cd "$http" && prove -I"$tls/lib" -lr t)
```

The normal suite stays offline. Go 1.18 or later enables the ephemeral
loopback server in `develop/server.go`. It creates a temporary CA, requires
TLS 1.3 and uses IPv4 loopback only. The default-backend test also requires
IO::Socket::SSL with TLS 1.3. Set `EXTENDED_TESTING=1` to run the 1,000-step
X25519 vector. Published vectors and the signed X.509 fixtures run without
Go. Regenerate the latter with `go run t/x509/generate.go` only when
changing the fixtures. The keys are freshly generated each time.

For native Windows, use the [PowerShell example](../README.md#try-it-with-httptiny)
or select the `windows_live` input in the CI workflow. The latter removes
`SSL_CERT_FILE` for the live step so it also exercises the Strawberry Perl
bundle. Pushes and pull requests run local checks only.

The live test deliberately ignores proxies and verifies both the backend
and the server identity. It checks the first HTTP response separately from
following Google's redirect. Site results can change.

## Security expectations

Treat this as experimental. Correct outputs and successful requests establish
interoperability. They cannot establish timing safety. Even a client without a
long-lived private key handles ephemeral secrets and traffic keys. Avoid secret-
dependent branches and memory access. Perl's scalar conversions, allocations
and arithmetic make constant-time guarantees difficult. Document limitations
before recommending any deployment. See [RFC 7748 §5.1](https://www.rfc-editor.org/rfc/rfc7748#section-5.1)
and [RFC 9846 Appendix C](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-C).

## Maintaining the distrust list

`Distrust.pm` rejects a small set of compromised public keys. Apply this
check to every certificate supplied by the peer and to each potential
anchor in the local PEM file. A blocked local anchor is skipped. A blocked
peer certificate fails the handshake. Keep the CA bundle current as well.
This list has no online updater and does not cover general revocation or
the time-dependent trust policies of platform root stores.

For each addition, document the incident and the affected public keys,
verify the original certificate fingerprint against the issuer's list,
then compare the SPKI digest with an independent published source.
The digest covers the DER SubjectPublicKeyInfo including its algorithm
identifier. For example, given a verified public CA certificate in
`intermediate.crt`, the following commands reproduce the entry and its
public test fixture.

```sh
openssl x509 -in intermediate.crt -noout -fingerprint -sha256
openssl x509 -in intermediate.crt -pubkey -noout |
  openssl pkey -pubin -outform der > spki.der
openssl dgst -sha256 spki.der
openssl base64 -A -in spki.der
```

Update `t/distrust.t` and the development log alongside the list.
`t/x509.t` independently checks that leaf, issuer and trust-anchor keys
are all subject to the policy. Do not add a name-based exception.

## Working conventions

Start each new Perl source file, test and script with these lines, before any
package declaration. Apply the same order when editing the existing module.

```perl
use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);
```

Use postfix dereferencing in modules, tests and examples. Perl 5.24 supports
`$items->@*`, `$fields->%*`, `$items->$#*` and `$buffer->$*` under
`use v5.24`. Use `$items->@[0, 1]` and `$fields->@{qw(name value)}` for slices.

Keep code comments and documentation in English. Run `perl -Ilib -c` on changed
Perl files and `prove -lr t` (or `prove -lr t xt` when present). Keep ordinary
tests offline. Check Perl 5.24 and a recent Perl, including integer width and
byte-string behavior. The local macOS checkout and Ubuntu dev-container are
available for cross-platform checks.

## Development workflow and permissions

These permissions apply to this project and its HTTP::Tiny integration.

* Create a branch per feature, commit focused changes in English and include
  the trailer `Co-authored-by: Codex <267193182+codex@users.noreply.github.com>`.
  After tests pass, merge into the default branch and push. Branches, pushes,
  pull requests and merges are authorized for `skaji/perl-pure-tls` and the
  `skaji/HTTP-Tiny` fork.
* Verify the push URL before publishing. The local HTTP-Tiny checkout lives
  under `Perl-Toolchain-Gang/`, but its fork remote is named `skaji` and the
  current branch is `master`. Keep all GitHub operations for HTTP-Tiny within
  the fork. Do not open upstream pull requests or publish CPAN releases.
* On macOS use tinyenv Perl 5.24 and 5.44. Installing CPAN modules with
  `cpanm -nq` or `cpm -g` is allowed for tinyenv Perls under `/Users/skaji`.
  Check the interpreter and install destination first. Never install into
  the system Perl or outside that home directory on the host. Ask before
  installing anything with Homebrew.
* Use the disposable Apple container `dev-container` for Linux checks or
  experiments that might disturb the host. Package installation and system
  changes inside the container are authorized. Run commands as follows.

  ```sh
  container exec --user skaji --workdir /home/skaji --env USER=skaji dev-container zsh -lc 'perl -V'
  ```

At each milestone, update the roadmap and log the decisions, test results,
any benchmarks, remaining limitations and next step in `develop/` so another
session can resume from the repository.

## Local reading guide

Paths are relative to `~/src/github.com/`.

| Source | What to study |
| --- | --- |
| `golang/go/src/crypto/tls/handshake_client_tls13.go` | Handshake states, transcript and key transitions |
| `golang/go/src/crypto/x509/verify.go` | Chain building and hostname checks |
| `ziglang/zig/lib/std/crypto/tls/Client.zig` | Client record processing and buffering |
| `openssl/openssl/ssl/statem/statem_clnt.c` | Message ordering and error paths |
| `Perl-Toolchain-Gang/HTTP-Tiny/lib/HTTP/Tiny.pm` | Socket ownership, verification options and connection reuse |
