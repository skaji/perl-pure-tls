# Developing Perl::Standalone::TLS

Start with the [public API](../README.md). The [native guide](native.md)
covers the connection lifetime, binary interface, certificate policy and
packaging. See [Linux](linux.md) and [Windows](windows.md) for the reference
cross builds and [benchmarks](benchmarks.md) for startup, memory and transfer
measurements. The [log](history.md) preserves the original experiments.
Use the [roadmap](roadmap.md) for current work.

## Runtime dependencies

Run these commands from the checkout root in a Unix shell.

```sh
cpm install -L native-build/deps --top-level-phase runtime
export PERL5LIB="$PWD/native-build/deps/lib/perl5${PERL5LIB:+:$PERL5LIB}"
perl -Ilib -MPerl::Standalone::TLS -e 'print Perl::Standalone::TLS->ca_file, "\n"'
```

An older local installation of Perl::Standalone::Native can shadow the
runtime. Check that `perl -MPerl::Standalone::Native -e 'print $Perl::Standalone::Native::VERSION'`
reports at least v0.2.0. The checkout includes the HTTP::Tiny fork for
the integration tests. The TLS module itself does not depend on HTTP::Tiny.

## Reproduce the integration tests

```sh
perl -Ilib -c lib/Perl/Standalone/TLS.pm
perl develop/fatpack-native.pl >native-build/native-get.pl
perl native-build/native-get.pl --check
prove -lr t xt
```

The default suite stays offline. Install Go 1.18 or later for the loopback
tests. To reuse a server binary, run `go build -o native-build/fixture develop/server.go`
and set `STANDALONE_TLS_FIXTURE` to its absolute path. Rebuild it when
changing the fixture. `STANDALONE_TLS_LIVE=1 prove -lv xt/live.t` makes
public requests to GitHub and Google. It needs internet access and a PEM
bundle.

| Test | What it checks |
| --- | --- |
| t/00_use.t | Lazy loading, public methods and configured CA paths |
| t/native.t | Missing or damaged images, startup failures and handle lifetime |
| t/ownership.t | Thread clones and fork on supported Perls |
| t/client.t | Reference identities, empty trust store and pooling boundaries |
| t/loopback.t | DNS and IP authentication, all three suites and groups, version and ALPN errors, fragmented I/O, close and truncation |
| xt/http-tiny.t | Reuse, uploads, redirects, CONNECT, timeouts and authentication failures |
| xt/default.t | The fork's default IO::Socket::SSL backend when installed |
| xt/embedded-images.t | Committed images and target selection |
| xt/native-fatpack.t | Single-script startup and loopback HTTPS with restricted module paths |

The test root in `t/data/root.pem` comes from the original Go-generated
fixture at `9ae40d3:t/x509/fixtures.json`. Only offline tests use it.
Each live loopback server generates its own temporary CA.

## Updating the native client

Use Rust and a C toolchain for builds. Keep the release images synchronized
with the manifest, lockfile and adapter. Run these checks before generating
images.

```sh
cargo fmt --manifest-path native/Cargo.toml -- --check
cargo clippy --locked --manifest-path native/Cargo.toml -- -D warnings
```

The [CI workflow](../.github/workflows/ci.yaml) exercises committed images
and host rebuilds separately. Use the manual `native_bundle` option to
package all five committed libraries, verify the script digest and test
the same file on multiple platforms. The optional artifact expires after
seven days. A matching digest checks the transfer. Review the origin of
the compiled code separately.

## Security expectations

Keep verification mandatory and use the original requested host for
server authentication, including through proxies. Preserve the distinction
between a clean close and an abrupt TCP EOF. After a fatal TLS or I/O
error, discard the connection. Never send pending HTTP bytes to an
unauthenticated peer. Keep trace logging of secrets disabled.

Review dependency updates, the native loader, the FFI lifetime and
verification policies independently. A successful test run demonstrates
interoperability within the test matrix. It cannot establish timing
safety, guaranteed erasure or suitability for sensitive applications.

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
  pull requests and merges are authorized for `skaji/perl-standalone-tls` and the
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
| `lib/HTTP/Tiny.pm` | Socket ownership, verification options and connection reuse |
