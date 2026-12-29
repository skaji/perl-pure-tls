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
* The [native backend](native.md) uses the optional Perl::Pure::Native
  module to load precompiled record and key exchange code at first use.
* The [agent workflow](agents.md) covers parallel implementation,
  independent tests and integration.

Use a Git checkout for development. The distribution archive excludes
`develop/`, `eg/`, `native/` and `xt/`.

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

Prioritize correctness, verification and working HTTP requests. Compare
[ChaCha20](#benchmark-chacha20) and [AES-GCM](#benchmark-aes-gcm) on the
same machine and Perl build.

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

## Benchmark ChaCha20

Run from the checkout root. Each mode discards one warm-up, checks the
result outside the timed section and reports the median and individual
times in milliseconds. The last argument sets the number of timed runs.

```sh
perl -Ilib develop/bench-chacha20.pl all 7
perl -Ilib develop/bench-chacha20.pl sizes 7
perl -Ilib -I../HTTP-Tiny/lib develop/bench-chacha20.pl https 3
```

For a quick comparison replace `all` with one of the following modes.
Each sample processes up to 256 KiB in whole calls.

| Mode | Work per call |
| --- | --- |
| `block` | Generate one 64-byte ChaCha20 block with the scalar implementation |
| `crypt` | Encrypt a 4 KiB buffer with ChaCha20 |
| `sizes` | Measure ChaCha20 separately at sizes from 64 through 16624 bytes and compare with scalar blocks |
| `poly1305` | Authenticate a fixed 16, 64, 1024, 4096 or 16384 byte message, reporting each size separately |
| `open` | Authenticate and decrypt a 4 KiB record |

Check the reported IV size when comparing results. Poly1305 uses five
26-bit limbs with 64-bit integers and ten 13-bit limbs with 32-bit
integers. Both paths run the same [reference tests](../t/poly1305.t).

The separate `https` mode disables native acceleration. It requires the
HTTP::Tiny fork, Go and IO::Socket::SSL with TLS 1.3. It downloads 10 MiB
over a reused loopback connection and verifies the body and connection ID.
Check the negotiated suites in the output before comparing the two backends.

The `all` mode includes `block`, `crypt`, `poly1305` and `open`. Use
`sizes` separately to measure the transition to [bitsliced ChaCha20](history.md#2026-12-28--bitsliced-chacha20)
and the extra counter block at 4097 bytes. A 4 KiB TLS application
record includes at least one more byte for the inner content type.

The scalar double round in `_block` is checked in. To regenerate the loop body,
run `perl develop/generate-chacha20.pl` and replace the contents of the
ten-iteration loop with its output. No generator runs at install or load time.

## Benchmark AES-GCM

Run from the checkout root with the [HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny)
on the library path for HTTPS. The optional differential checks use Node.js.
Neither tool is required by the AES-GCM module. The benchmark disables
automatic acceleration so the Perl baseline stays comparable across
releases. Use `records --native` or `download --native` to require the
bundled backend.

```sh
perl -Ilib develop/bench-aesgcm.pl all 7
perl -Ilib develop/bench-aesgcm.pl stages 7 4097
perl -Ilib develop/bench-aesgcm.pl records 7
perl -Ilib develop/bench-aesgcm.pl records 7 --native
perl -Ilib develop/bench-aesgcm.pl batches 7
perl -Ilib -I../HTTP-Tiny/lib develop/bench-aesgcm.pl https 5
perl -Ilib -I../HTTP-Tiny/lib develop/bench-aesgcm.pl https 5 sizes
perl -Ilib -I../HTTP-Tiny/lib develop/bench-aesgcm.pl download 9 --file
/usr/bin/time -l perl -Ilib develop/bench-aesgcm.pl memory 4 16385
perl -Ilib develop/check-aesgcm.pl random 1024
perl -Ilib develop/check-aesgcm.pl all
```

* `raw` uses the byte-key API and works with the original library.
  `stages` separates key expansion, AES counters and GHASH. It also
  measures authenticated decryption on records 1, 4 and 9 to capture
  setup costs at each table threshold.
* `batches` compares one, two, four and (for 4 KiB) eight buffered
  AES-128-GCM records. Each row times one complete batch, including
  tag checks, using fixed test inputs and a warmed key.
* `records` compares warmed contexts with ChaCha20-Poly1305. Omitting the
  byte count also exercises mixed lengths under one key. `all` runs
  `raw`, `stages` and `records`. Timings are medians after one discarded sample.
  Add `--native` to `records` to time calls through Perl::Pure::Native,
  including the byte-buffer copies. The maximum plaintext size is 16,385
  bytes including the inner type. Fixed inputs and repeated nonces are
  for measurement only.
* `https` times the first GET on a new connection and later GETs on one
  verified connection. Append `short`, `4` or `16` to select one case.
  The latter two download 10 MiB with 4 or 16 KiB server writes. The
  benchmark restricts the offer locally and checks the negotiated suite,
  response and connection identity. Use `sizes` to compare AES-128-GCM
  and ChaCha20-Poly1305 for 1, 16 and 100 KiB, then 1 and 10 MiB. The
  server writes at most 4 KiB at a time in this mode.
* `download` limits the comparison to AES-128-GCM on both backends and
  defaults to the two 10 MiB responses. Use the same HTTP::Tiny fork,
  Go fixture and Perl interpreter for all runs. Each ratio is elapsed
  time divided by the IO::Socket::SSL median for the same case.
* `memory` retains the requested number of independent keys after 16 seals
  each. Compare peak RSS with zero keys in a fresh process. Use
  `/usr/bin/time -v` on Linux.
* The checker compares seal and open with Node.js. `random` varies keys,
  input lengths and associated data, and checks tamper rejection. `all`
  covers every permitted data length under one AES-128 key.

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
session tickets and key changes. All writes remain in Perl.

Use only for controlled tests. Kernel support for TLS 1.3 KeyUpdate varies.
A failed rekey or a fragmented KeyUpdate that stalls kernel delivery ends
the connection. The socket cannot return to ciphertext reads. Close it
on every failure. The kernel can also hide partial records from user
space, so the same record counting and idle checks cannot be guaranteed.
The subclass is excluded from the distribution and never loaded by
default.

### Unix worker experiment

This checkout-only benchmark uses Perl core modules and Unix processes
to authenticate and decrypt AES-128-GCM records on multiple CPU cores.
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
own copy of the receive key and tables. Dropping references on a key
change or close does not guarantee erasure from process memory. The
ordinary client never loads this module or forks.

## Reproduce the integration tests

Run from the perl-pure-tls checkout after following the quick start. Set
`http` to the fork's actual location if it differs. On the development Mac
it is `../../Perl-Toolchain-Gang/HTTP-Tiny`.

```sh
http=../HTTP-Tiny
prove -I"$http/lib" -lr t xt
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

Check the TAP output for skips. A stock HTTP::Tiny skips the adapter tests.
The fork's [package metadata](https://github.com/skaji/HTTP-Tiny/commit/69445370b8271a617b367d2aec79ccc167d3f8c0)
declares Perl::Pure::TLS as a prerequisite. The backend still needs to be
selected explicitly at runtime. CI tests the two checkouts together. When
updating the fork revision, change `HTTP_TINY_REF` in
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
    prove -I../HTTP-Tiny/lib -lv xt/live.t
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
