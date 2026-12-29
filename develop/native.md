# Native acceleration for a fatpacked TLS client

The [example](../eg/native-get.pl) can ship as one Perl script with
prebuilt images for Linux and macOS on amd64 and arm64, and for 64-bit
Strawberry Perl on Windows amd64. It uses the
[HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny) and the same verified
TLS client as the [regular example](../eg/get.pl). The standalone script
includes [Perl::Pure::Native](https://github.com/skaji/perl-pure-native).
When using the library directly, put Perl::Pure::Native v0.0.1 or later
on the Perl search path to enable acceleration.

**Experimental.** An incompatible native image can crash Perl. Neither
the client nor this integration has had an independent security audit.
Do not use it to protect sensitive data.

## User experience

| Priority | Goal |
| --- | --- |
| Must | Use only core modules on Unix and modules supplied by Strawberry Perl on Windows. |
| Must | Work without OpenSSL. |
| Must | Require no compiler on the user's machine. |
| Must | Run without an installation step. |
| Must | Distribute a single fatpacked script. |
| Should | Provide fast HTTPS transfers, including on reused connections. |
| Nice to have | Avoid extracting files at runtime. |

The user still needs trusted roots. Set `SSL_CERT_FILE` to a PEM bundle
if the system bundle cannot be found. The existing [Strawberry Perl
exceptions](README.md#scope-of-pure-perl) apply on Windows.

## Use the script

Only copy `native-build/native-get.pl` to the target machine. No companion
directory, compiler, OpenSSL, CPAN install or external command is required.

```sh
perl native-get.pl --check
perl native-get.pl --native --check
perl native-get.pl https://www.google.com/ >page.html
perl native-get.pl --pure https://www.google.com/ >page-perl.html
```

The example reports the selected backend on stderr. It writes the body
of a successful HTTPS GET to stdout and disables proxies and redirects.
`--check` initializes the client without opening a connection.
`--native` requires the embedded accelerator. `--pure` skips the loader
entirely. By default the script tries native initialization once, then uses
Perl if initialization failed. A record authentication error is always fatal.

## Pack the checked-in images

The [image module](../lib/Perl/Pure/TLS/Native/Images.pm) contains all five
targets. The default packer uses this module even when a previous build
is present. The packer needs Perl::Pure::Native at build time. To use
a local checkout, set `PERL5LIB` to its `lib` directory. Set `http` to
the HTTP::Tiny fork's `lib` directory.

```sh
http=../HTTP-Tiny/lib
mkdir -p native-build
perl develop/fatpack-native.pl "$http" >native-build/native-get.pl
perl native-build/native-get.pl --native --check
```

To test the checked-in backend without packing a script, run
`perl -Ilib -I"$http" eg/native-get.pl --native --check`.

## Rebuild all five targets with GitHub Actions

For a trusted revision, run [CI](../.github/workflows/ci.yaml) manually
with `native_bundle` selected. Each native runner builds and tests its own
library. A single job then packages them with the pinned HTTP::Tiny fork.
All five runners check the SHA-256 of that same script, run its startup
self-test and exercise verified HTTPS against the loopback fixture.

```sh
gh workflow run ci.yaml --ref main -f native_bundle=true
# After the run succeeds, replace RUN_ID with its numeric ID.
gh run download RUN_ID -n native-get -D native-build/ci
shasum -a 256 native-build/ci/native-get.pl
```

Compare the digest with the run summary before use. The `native-get`
artifact contains only the experimental script and expires after seven
days. This is a development build. A matching digest checks the transfer
and does not authenticate the build environment.

## Rebuild from source

Use a trusted checkout on a build machine with Perl, a C compiler, the
platform linker and inspection tools. Install Perl::Pure::Native and put
its `perl-pure-native` command on `PATH`. The example below installs it
from a sibling checkout. Go 1.18 or later runs the offline HTTPS fixture.
Use `--use-build` and put `native-build/lib` first on the module path to
test a new image without overwriting the checked-in set.

```sh
http=../HTTP-Tiny/lib
cpm install -L native-build/deps ../perl-pure-native
export PATH="$PWD/native-build/deps/bin:$PATH"
export PERL5LIB="$PWD/native-build/deps/lib/perl5${PERL5LIB:+:$PERL5LIB}"
perl develop/build-native.pl
target=$(perl -MPerl::Pure::Native -e 'print Perl::Pure::Native::target()')
perl develop/embed-native.pl "$target"
perl develop/fatpack-native.pl --use-build "$http" >native-build/native-get.pl
perl native-build/native-get.pl --native --check
PURE_TLS_TEST_NATIVE=1 prove -Inative-build/lib -Ilib -I"$http" -r t xt
```

To rebuild the full set, run `perl develop/build-native.pl arm64` and
`perl develop/build-native.pl amd64` on both macOS and Linux at the same revision.
The macOS build uses Apple Clang with a macOS 11 deployment target.
Linux cross-builds expect `aarch64-linux-gnu-` or `x86_64-linux-gnu-`
GCC and binutils.

Build the Windows DLL with `perl develop/build-native.pl` on Windows
using a recent 64-bit Strawberry Perl with MinGW-w64 GCC and `objdump`.
Alternatively, run `perl develop/build-native.pl windows-amd64` on Unix
with `x86_64-w64-mingw32-gcc` and `x86_64-w64-mingw32-objdump` on `PATH`.
The DLL links the stack probe from libgcc and imports no DLLs. The
compiler is only needed to rebuild the image.

Collect the five `native-build/tls-*` files in one `native-build/`
directory and package them together.

```sh
perl develop/embed-native.pl darwin-arm64 darwin-amd64 linux-arm64 linux-amd64 windows-amd64
perl develop/fatpack-native.pl --use-build "$http" >native-build/native-get.pl
```

The [build script](build-native.pl) compiles multiple source files with
target-specific flags and checks that each library exports just
`pptls_transform`. The [embedding step](embed-native.pl) invokes the CLI
once for the complete set. The equivalent packaging command, before
adding the required license notices, is shown below.

```sh
perl-pure-native --module Perl::Pure::TLS::Native::Images \
    --output-dir native-build/cli-example \
    --image darwin-arm64=native-build/tls-darwin-arm64 \
    --image darwin-amd64=native-build/tls-darwin-amd64 \
    --image linux-arm64=native-build/tls-linux-arm64 \
    --image linux-amd64=native-build/tls-linux-amd64 \
    --image windows-amd64=native-build/tls-windows-amd64
```

The CLI checks each binary's format and CPU, compresses and encodes it
and records its SHA-256 digest. Each invocation replaces the target set.
Use `develop/embed-native.pl` for distribution so both the BearSSL and
sse2neon notices travel with the generated images. The [packer](fatpack-native.pl)
combines the TLS modules, the selected `Images.pm`, the Perl::Pure::Native
runtime, the fork's `HTTP/Tiny.pm` and the entry script.
It adds an `@INC` hook that opens each bundled module from memory.
To update the tracked module, copy the verified five-target
`native-build/lib/Perl/Pure/TLS/Native/Images.pm` to
`lib/Perl/Pure/TLS/Native/Images.pm` and run `prove -l xt/embedded-images.t`.
The distribution archive excludes the native sources and development tools.

To package another program, pass its path as the second argument to
`develop/fatpack-native.pl`. The program must supply any additional
non-core dependencies.

## Select the backend

The first TLS connection tries the native backend once per interpreter.
If Perl::Pure::Native is missing, the platform is unsupported or initialization
fails, subsequent connections use Perl without repeating the probe.
Loading the TLS module or looking up a CA file leaves the images unloaded.

The application can override the default before opening a connection.

```perl
use Perl::Pure::TLS::Native;
Perl::Pure::TLS::Native->disable;  # Use Perl without trying to load an image
# Perl::Pure::TLS::Native->enable; # Require native support or die
```

Use `Perl::Pure::TLS::Native->try_enable` to probe explicitly and get a
boolean result. Both `enable` and `try_enable` can retry after a failed
probe or `disable`. Pass `'file'` to either method before the first
connection to avoid `memfd_create`. Disabling an active backend keeps
its library mapped. Each connection keeps its initial choice throughout
the handshake and later key changes, including on reused HTTP connections.
Authentication failures never trigger a retry with another backend.

## Shared byte bridge

[Perl::Pure::Native](https://github.com/skaji/perl-pure-native) owns the
Perl ABI checks, image verification, loading and XSUB. The TLS libraries
contain no Perl symbols. The [Perl adapter](../lib/Perl/Pure/TLS/Native/Crypto.pm)
loads one library and binds a single [C function](../native/tls.c).

```perl
my $lib = Perl::Pure::Native->load(Perl::Pure::TLS::Native::Images::images());
my $invoke = $lib->function('pptls_transform');
```

The first byte selects the operation. A successful call returns bytes,
including a possible empty string. An unsuccessful call returns `undef`.
The output buffer must hold 16,401 bytes for a full-size record, including
the inner content type and the 16-byte authentication tag. An undersized
bridge fails the startup self-test even for a small record.

Linux tries a sealed anonymous file first. macOS and the Linux fallback
use a temporary file under `/tmp`. Select `'file'` before connecting if a
sandbox terminates the process on `memfd_create`. Windows keeps the bridge
and TLS DLLs in separate temporary directories while loaded. The loader
removes the files on normal shutdown of the last interpreter using them.
A digest catches packaging errors, but cannot establish trust in a binary.
An incompatible ABI may crash the interpreter during initialization.

## TLS integration

[CipherSuite.pm](../lib/Perl/Pure/TLS/CipherSuite.pm) selects the record
implementation. [X25519.pm](../lib/Perl/Pure/TLS/X25519.pm) routes public
key generation and shared-secret computation through the same image.
The handshake, transcript, key schedule, sequence numbers, record framing,
certificate verification and P-256 key exchange stay in Perl.

Prefer a small, maintained external implementation with a review history,
a compatible license and documented timing assumptions. Consider writing
a primitive in C only if no suitable external implementation fits.
The [native adapters](../native/crypto/README.md) use selected BearSSL
sources for AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 and X25519.
The image includes portable AES and GHASH as well as CPU-specific paths.
An AEAD call authenticates the whole tag before releasing plaintext.
Startup checks all three suites against known records, including modified
tags, and checks X25519 against RFC 7748. A passing test suite does not
establish constant-time execution or secure erasure of copies in Perl.
See the adapter notes for source revisions, license terms, CPU assumptions
and stack usage.

## Measurements

The Unix comparison predates the Windows TLS image. It uses the
[integrated bridge at 1375d5e](https://github.com/skaji/perl-pure-tls/tree/1375d5e)
and the [shared bridge at 6bfed83](https://github.com/skaji/perl-pure-tls/tree/6bfed83).
Each standalone script includes the same HTTP::Tiny fork and all four
Unix TLS targets. Both ran on an Apple M2
with Perl 5.44.0 on macOS and Perl 5.42.3 in an arm64 Linux container.
Each cell is a median of 27 samples across three runs of nine. Each run
discarded a warm-up and the order of the two versions alternated.

### Throughput

The client verified a loopback server's certificate and downloaded 10 MiB
to a temporary file with TLS_AES_128_GCM_SHA256. The server wrote either
4 KiB or 16 KiB at a time. Times in milliseconds include the handshake
for new connections and exclude backend initialization for both cases.
The benchmark checks the downloaded bytes and connection reuse outside
the timer.

| System | Writes | Connection | Integrated | Shared | Pure Perl |
| --- | --- | --- | ---: | ---: | ---: |
| macOS | 4 KiB | New | 60.06 | 60.64 | 406.94 |
| macOS | 4 KiB | Reused | 36.02 | 36.56 | 364.51 |
| macOS | 16 KiB | New | 46.34 | 46.28 | 370.63 |
| macOS | 16 KiB | Reused | 21.90 | 21.92 | 315.23 |
| Linux | 4 KiB | New | 53.41 | 53.30 | 488.87 |
| Linux | 4 KiB | Reused | 31.49 | 31.71 | 441.32 |
| Linux | 16 KiB | New | 38.24 | 38.14 | 441.82 |
| Linux | 16 KiB | Reused | 16.77 | 16.54 | 391.72 |

A separate record benchmark opens 16,385 bytes of plaintext including
the inner type. Times below are microseconds per operation. Small calls
show the overhead more clearly. Opening a 65-byte AES-GCM record on macOS
took 2.3 µs with the integrated bridge and 2.7 µs with the shared one.

| System | Operation | Integrated | Shared |
| --- | --- | ---: | ---: |
| macOS | AES-128-GCM seal | 9.6 | 9.4 |
| macOS | AES-128-GCM open | 9.5 | 9.4 |
| macOS | ChaCha20-Poly1305 open | 35.8 | 35.4 |
| Linux | AES-128-GCM seal | 7.8 | 7.8 |
| Linux | AES-128-GCM open | 7.8 | 7.8 |
| Linux | ChaCha20-Poly1305 open | 32.1 | 32.2 |

### Startup

Each sample launches Perl, runs the packed script with `--check` or a
single verified 1 KiB GET and waits for the process to exit. The pure
Perl column uses the shared bridge script with `--pure`. Times are in milliseconds.

| System | Work | Integrated | Shared | Pure Perl |
| --- | --- | ---: | ---: | ---: |
| macOS | Startup | 84.18 | 108.01 | 49.77 |
| macOS | Startup + GET | 106.17 | 135.82 | 94.05 |
| Linux | Startup | 41.06 | 41.74 | 37.40 |
| Linux | Startup + GET | 63.73 | 63.56 | 81.09 |

The shared backend loads two libraries on first use. In a separate
27-process measurement, the two `DynaLoader::dl_load_file` calls took
27.5 and 26.5 ms on macOS, compared with 28.0 ms for the integrated
library. On Linux the two calls each took about 0.02 ms with anonymous
memory files. A short-lived macOS command making one small request can
save time by selecting `--pure`. A long-running client pays for loading
once per interpreter.

The four-target TLS image module shrank from 121,161 to 116,431 bytes.
Including the separate Perl::Pure::Native runtime and its five bridge
images increased the standalone example from 347,899 to 364,068 bytes.

### Windows amd64

A [Windows runner](https://github.com/skaji/github-actions-playground/actions/runs/52499501642/job/162417707467)
with Strawberry Perl 5.42.0 and an AMD EPYC 9V45 ran the same 10 MiB
loopback download using the five-target script packed on Linux. The
benchmark used the checked-in DLL, verified each response and checked
connection reuse. Each time is the median of 27 samples across three
runs of nine, with a separate warm-up for each run. Native initialization
took 55–71 ms per process and is excluded from the transfer times.

| Server writes | Connection | Native | Pure Perl | Speedup |
| --- | --- | ---: | ---: | ---: |
| 4 KiB | New | 82.54 ms | 696.97 ms | 8.4× |
| 4 KiB | Reused | 55.42 ms | 639.37 ms | 11.5× |
| 16 KiB | New | 56.34 ms | 658.67 ms | 11.7× |
| 16 KiB | Reused | 28.86 ms | 580.46 ms | 20.1× |

### Current image sizes

Adding Windows amd64 brings the TLS image module to 147,573 bytes and the
standalone example to 395,346 bytes. The four Unix libraries are unchanged.
These sizes vary with compiler, linker and revision.

| Target | TLS library bytes | Compressed Base64 bytes including line breaks |
| --- | ---: | ---: |
| darwin-arm64 | 51,616 | 23,157 |
| darwin-amd64 | 38,800 | 26,010 |
| linux-arm64 | 66,592 | 31,846 |
| linux-amd64 | 50,288 | 32,389 |
| windows-amd64 | 47,616 | 31,019 |

### Reproduce a run

After packing the checked-in images, run these commands from the checkout.
The transfer benchmark uses the checkout's `t/lib/Loopback.pm`. Remove
`--no-reference` to include IO::Socket::SSL when installed. Run the same
benchmark script against both versions to compare them.

```sh
go build -o native-build/fixture develop/server.go
perl develop/fatpack-native.pl "$http" develop/bench-aesgcm.pl >native-build/bench.pl
perl native-build/bench.pl records 9 --native
perl native-build/bench.pl download 9 --file --fixture native-build/fixture --no-reference
perl native-build/bench.pl download 9 --file --fixture native-build/fixture --no-reference --native
PURE_TLS_FIXTURE=native-build/fixture perl develop/bench-native-startup.pl 9
```

## Earlier prototypes

The original macOS arm64 experiment replaced only AES-128-GCM receive
processing with OpenSSL EVP. On Perl 5.44.0 a 10 MiB loopback download
took 43.42 ms on a new connection and 10.11 ms on a reused connection.
The static bundle was roughly 4.2 MiB, and Linux builds still depended
on glibc. These figures came from separate runs with a different prototype.
The current script uses no OpenSSL code.
