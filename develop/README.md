# Perl::Pure::TLS development notes

The [HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny) can make verified
HTTP/1.1 requests with the experimental Perl TLS 1.3 client. Start with the
[public example](../README.md#try-it-with-httptiny) or run the offline
tests below.

* The [roadmap](roadmap.md) describes the current implementation.
  [Remaining work](roadmap.md#remaining-work) lists the next checks, open
  design questions and features we chose to defer.
* The [development log](history.md) records past decisions, measurements
  and test environments. Each entry describes the code at that milestone.
* The [native code guide](native.md) covers the required Perl::Pure::Native
  runtime, rebuilding the libraries and packaging a standalone script.
* The [agent workflow](agents.md) covers parallel implementation,
  independent tests and integration.

Use a Git checkout for development. The distribution archive excludes
`develop/`, `eg/`, `native/` and `xt/`.

## Runtime dependencies

The TLS client needs Perl 5.24 or later and
[Perl::Pure::Native](https://metacpan.org/pod/Perl::Pure::Native) v0.0.1
or later on a [supported platform](../README.md#requirements). The
[standalone script](native.md#pack-the-checked-in-images) bundles this
runtime along with the TLS images and HTTP::Tiny fork. From the TLS
checkout, install the runtime and CLI from CPAN and set the search paths
for the current shell.

```sh
cpm install -L native-build/deps --top-level-phase runtime
export PATH="$PWD/native-build/deps/bin:$PATH"
export PERL5LIB="$PWD/native-build/deps/lib/perl5${PERL5LIB:+:$PERL5LIB}"
```

If you previously installed a development copy of v0.0.1 in this directory,
run `cpm install -L native-build/deps --reinstall Perl::Pure::Native` once.
The development copy and the first CPAN release share a version number.

Use Perl core modules for the rest of the Unix client. On Windows use
the modules bundled with Strawberry Perl. Load `Win32::API` only for
entropy and `Mozilla::CA` only for the default Windows trust bundle.
Keep test and build dependencies separate. The Go fixture, Node.js
reference checks and IO::Socket::SSL benchmarks are development tools.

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

## Benchmark TLS records and HTTPS

Run from the checkout root. Each row discards a warm-up, checks results
outside the timed section and reports the median and individual times.
The HTTPS modes use the HTTP::Tiny fork and Go fixture. They compare with
IO::Socket::SSL using TLS 1.3 and AES-128-GCM. Pass `--no-reference` to
omit this comparison.

```sh
perl -Ilib develop/bench-aesgcm.pl records 7
perl -Ilib develop/bench-aesgcm.pl records 7 4097
perl -Ilib -I../HTTP-Tiny/lib develop/bench-aesgcm.pl https 5
perl -Ilib -I../HTTP-Tiny/lib develop/bench-aesgcm.pl https 5 sizes
perl -Ilib -I../HTTP-Tiny/lib develop/bench-aesgcm.pl download 9 --file
```

* `records` times seal and open for all three suites, including copies
  across the Perl::Pure::Native bridge. The byte count includes the
  inner type and can reach 16,385. Omit it to measure four sizes and a
  mixture under one key. The fixed inputs are for measurement only.
* `https` tests each suite on new and reused connections. Append `short`,
  `4` or `16` to select one case. The latter two download 10 MiB with
  4 or 16 KiB server writes. Use `sizes` for responses from 1 KiB to
  10 MiB. The benchmark checks the negotiated suite and response.
* `download` tests AES-128-GCM and defaults to both 10 MiB cases.
  Each ratio divides elapsed time by the IO::Socket::SSL median for
  the same case. Measure [process startup](native.md#measurements)
  separately.

The optional [Node.js comparison](check-aead.pl) checks seal and open
for all three suites. Use `vectors` to reproduce the expectations in
[`t/aead.t`](../t/aead.t), `random` to vary inputs and check tamper
rejection, or `all` to cover every input length from 0 through 16,385.

```sh
perl -Ilib develop/check-aead.pl vectors
perl -Ilib develop/check-aead.pl random 1024
perl -Ilib develop/check-aead.pl all
```

The `download`, `ktls` and `workers` modes use HTTP::Tiny's `get` by
default. Add `--file` to stream the response through `mirror`. The timer
includes file creation, writing, close and rename. It excludes reading
the file back, comparing all 10,485,760 bytes and deleting the file.
No fsync is requested. A fresh destination prevents conditional requests.
The new-connection sample includes TCP setup, a full TLS 1.3 handshake
and certificate verification. Reuse is checked using the server's
connection ID. Both clients use the same ephemeral CA and IPv4 loopback.

For a guest without Go, build the server for the guest on the host and
copy it alongside the checkout. Pass `--fixture ./fixture` to any HTTPS
mode. Change `GOARCH` to `arm64` as needed.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o fixture develop/server.go
```

### Linux kTLS experiment

The checkout includes a receive-only [kernel TLS](https://docs.kernel.org/networking/tls.html)
subclass for LP64 Linux on x86-64 and arm64. It needs a kernel with
`CONFIG_TLS` and the negotiated cipher, and a Perl with `syscall`. It
does not load kernel modules explicitly. No external FFI module is used.

```sh
perl -Ilib -Idevelop/lib develop/check-ktls.pl
perl -Ilib -Idevelop/lib -I../HTTP-Tiny/lib develop/bench-aesgcm.pl ktls 9 --file
```

Use `check-ktls.pl require` to require successful rekeying or `reject`
to check failure on an older kernel. Append `chacha` after the argument
to include ChaCha20-Poly1305 where available. The default checks both
AES suites. The HTTP benchmark offers only AES-128-GCM and uses the
usual certificate verification. Compare `TlsRxSw` in `/proc/net/tls_stat`
before and after the run on an otherwise idle machine.

The experiment calls `Perl::Pure::TLS::KTLS->connect` instead of the
default class. The Perl client finishes the handshake and any partial
record before handing the receive key, IV and next sequence number to
the kernel. The kernel authenticates records, removes padding and can
combine multiple application records in one read. Perl processes alerts,
session tickets and key changes. The client continues to protect
outgoing records with the bundled library.

Use only for controlled tests. Kernel support for TLS 1.3 KeyUpdate varies.
A failed rekey or a fragmented KeyUpdate that stalls kernel delivery ends
the connection. The socket cannot return to ciphertext reads. Close it
on every failure. The kernel can also hide partial records from user
space, so the same record counting and idle checks cannot be guaranteed.
The subclass is excluded from the distribution and never loaded by
default.

### Unix worker experiment

This checkout-only benchmark uses Unix processes to authenticate and
decrypt AES-128-GCM records in parallel with the bundled library.
It runs in a single-threaded process and manages its own child processes.
Use it only with the loopback fixture. Do not start it from an application
that already owns keys, sockets, threads or a child-process manager.

```sh
perl -Ilib -Idevelop/lib develop/check-workers.pl
perl -Ilib -Idevelop/lib develop/check-worker-stall.pl
perl -Ilib -Idevelop/lib -I../HTTP-Tiny/lib develop/bench-aesgcm.pl workers 9 both 8 --file
```

Use `4` or `16` instead of `both` to select one server write size. The
last argument chooses 1 to 16 workers. The default is eight. The parent
starts the pool before the fixture and reports startup time separately.
HTTP timings exclude starting and stopping the pool. Account for CPU
time and memory across all processes when evaluating these results.

The parent sends each worker the current receive secret over a private
socket pair. Each job has an explicit sequence number and at most four
records. The parent reads ahead without blocking, up to 4 MiB and 4,096
records per batch. It commits authenticated data in order only after
every job succeeds. A control record, empty payload or authentication
failure triggers ordered replay through the serial parser. A broken or
stalled worker invalidates the connection and stops the pool. The stall
check deliberately takes about five seconds.

The pool handles one active connection at a time. Each worker holds its
own copy of the receive key. Dropping references on a key
change or close does not guarantee erasure from process memory. The
ordinary client never loads this module or forks.

## Reproduce the integration tests

Run from the perl-pure-tls checkout after installing the
[runtime dependencies](#runtime-dependencies). Set
`http` to the fork's actual location if it differs. On the development Mac
it is `../../Perl-Toolchain-Gang/HTTP-Tiny`.

```sh
http=../HTTP-Tiny
mkdir -p native-build
perl develop/fatpack-native.pl "$http/lib" >native-build/native-get.pl
prove -I"$http/lib" -lr t xt
tls=$PWD
(cd "$http" && prove -I"$tls/lib" -lr t)
```

The normal suite stays offline. Go 1.18 or later enables the ephemeral
loopback server in `develop/server.go`. It creates a temporary CA, requires
TLS 1.3 and uses IPv4 loopback only. The default-backend test also requires
IO::Socket::SSL with TLS 1.3. The standalone test uses the packed script
built above. Published vectors, including the 1,000-step X25519 test,
and the signed X.509 fixtures run without Go. Regenerate the latter
with `go run t/x509/generate.go` only when
changing the fixtures. The keys are freshly generated each time.

Check the TAP output for skips. A stock HTTP::Tiny skips the adapter tests.
The fork's [package metadata](https://github.com/skaji/HTTP-Tiny/commit/69445370b8271a617b367d2aec79ccc167d3f8c0)
declares Perl::Pure::TLS as a prerequisite. The backend still needs to be
selected explicitly at runtime. CI installs the runtime dependencies from
CPAN using `META.json` and tests both checkouts together. When updating the
fork revision, change `HTTP_TINY_REF` in
`.github/workflows/ci.yaml` for all jobs.

### Opt-in public HTTPS checks

Only run these checks when requests to GitHub and Google are appropriate.
The live test deliberately ignores proxies and confirms which backend
handled each connection. It accepts a redirect as the first response.
A separate request follows Google's redirect and checks that the client
authenticated the hostname of every hop.

```sh
PURE_TLS_LIVE=1 prove -I"$http/lib" -lv xt/live.t
```

The PowerShell equivalent restores the previous environment setting.

```powershell
$previous = $env:PURE_TLS_LIVE
try {
    $env:PURE_TLS_LIVE = '1'
    prove -Inative-build/deps/lib/perl5 -I../HTTP-Tiny/lib -lv xt/live.t
} finally {
    $env:PURE_TLS_LIVE = $previous
}
```

Selecting `windows_live` in the CI workflow also runs `eg/get.pl` on both
Strawberry Perl versions. It clears `SSL_CERT_FILE` for the live step to
exercise each distribution's own CA bundle. Pushes and pull requests run
offline tests only.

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
