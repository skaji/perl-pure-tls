# Perl::Pure::TLS development notes

The goal is to give [HTTP::Tiny](https://github.com/Perl-Toolchain-Gang/HTTP-Tiny)
an optional pure Perl TLS 1.3 client. The first end-to-end test is a verified
HTTP/1.1 GET of `https://github.com/` and `https://google.com/` using that
client. A redirect counts as a response. Test redirect following separately,
with a fresh identity check for each new host.

The repository currently contains a module skeleton and a load test.
[Roadmap](roadmap.md) describes the proposed implementation order.
[Development log](history.md) records the initial discussion, live observations
and commands for repeating them. Keep future decisions and experiments here
in English. The source archive excludes `develop/`.

## Scope of pure Perl

Implement the TLS protocol, cryptographic primitives and X.509 verification
in Perl. The initial goal excludes runtime dependencies on OpenSSL, XS crypto
modules and subprocesses. A core module can also use native code internally.
Check the actual backend before selecting a hash or big integer implementation.
OpenSSL is useful as an independent test peer.

Keep four things outside the protocol engine.

| Input | Responsibility |
| --- | --- |
| Entropy | Get secure bytes from the OS for ClientHello and ephemeral secrets. On Unix, read exactly the requested length from `/dev/urandom` or fail. Never fall back to Perl's `rand`. |
| Trust | Accept a caller-supplied PEM bundle of trusted roots. The peer supplies its leaf and usually intermediates. A root sent by the peer gains no trust from being sent. |
| Time and identity | Supply the current time for validity checks and the original URL hostname for SNI and certificate verification. |
| Transport | Let the caller own DNS, TCP, timeouts and partial reads and writes. |

Use controlled randomness and time in offline tests. Keep deterministic inputs
out of the normal HTTP client path. Decide later how to discover a maintained
CA bundle and how to obtain entropy on non-Unix systems.

## Security expectations

Treat this as experimental. Correct outputs and successful requests establish
interoperability. They cannot establish timing safety. Even a client without a
long-lived private key handles ephemeral secrets and traffic keys. Avoid secret-
dependent branches and memory access. Perl's scalar conversions, allocations
and arithmetic make constant-time guarantees difficult. Document limitations
before recommending any deployment. See [RFC 7748 §5.1](https://www.rfc-editor.org/rfc/rfc7748#section-5.1)
and [RFC 8446 Appendix C](https://www.rfc-editor.org/rfc/rfc8446#appendix-C).

## Working conventions

Start each new Perl source file, test and script with these lines, before any
package declaration. Apply the same order when editing the existing module.

```perl
use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);
```

Keep code comments and documentation in English. Run `perl -Ilib -c` on changed
Perl files and `prove -lr t` (or `prove -lr t xt` when present). Keep ordinary
tests offline. Check Perl 5.24 and a recent Perl, including integer width and
byte-string behavior. The local macOS checkout and Ubuntu dev-container are
available for cross-platform checks.

## Local reading guide

Paths are relative to `~/src/github.com/`.

| Source | What to study |
| --- | --- |
| `golang/go/src/crypto/tls/handshake_client_tls13.go` | Handshake states, transcript and key transitions |
| `golang/go/src/crypto/x509/verify.go` | Chain building and hostname checks |
| `ziglang/zig/lib/std/crypto/tls/Client.zig` | Client record processing and buffering |
| `openssl/openssl/ssl/statem/statem_clnt.c` | Message ordering and error paths |
| `Perl-Toolchain-Gang/HTTP-Tiny/lib/HTTP/Tiny.pm` | Socket ownership, verification options and connection reuse |
