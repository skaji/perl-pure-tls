# Native code in the standalone TLS client

The [example](../eg/native-get.pl) can ship as one Perl script with
prebuilt images for Linux and macOS on amd64 and arm64, and for 64-bit
Strawberry Perl on Windows amd64. It uses the
[HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny) and the same verified
TLS client as the [regular example](../eg/get.pl). The standalone script
includes [Perl::Standalone::Native](https://metacpan.org/pod/Perl::Standalone::Native).
The library requires Perl::Standalone::Native on the module
search path. The script supplies its own copy.

**Experimental.** An incompatible native image can crash Perl. Neither
the client nor this integration has had an independent security audit.
Do not use it to protect sensitive data.

## User experience

| Priority | Goal |
| --- | --- |
| Must | Bundle all dependencies beyond Perl core on Unix and Strawberry Perl on Windows. |
| Must | Work without OpenSSL. |
| Must | Require no compiler on the user's machine. |
| Must | Run without an installation step. |
| Must | Distribute a single fatpacked script. |
| Should | Provide fast HTTPS transfers, including on reused connections. |
| Nice to have | Avoid extracting files at runtime. |

The user still needs trusted roots. Set `SSL_CERT_FILE` to a PEM bundle
if the system bundle cannot be found. See the [runtime dependencies](README.md#runtime-dependencies)
for Windows entropy and trust roots.

## Use the script

Only copy `native-build/native-get.pl` to the target machine. No companion
directory, compiler, OpenSSL, CPAN install or external command is required.

```sh
perl native-get.pl --check
perl native-get.pl https://www.google.com/ >page.html
```

The example writes diagnostics to stderr and the body of a successful
HTTPS GET to stdout. Proxies and redirects are disabled. Use `--check`
to load the libraries and run the self-tests without opening a connection.
Failure exits with a nonzero status.

## Pack the checked-in images

By default the packer includes all five [TLS images](../lib/Perl/Standalone/TLS/Native/Images/)
and their matching bridges. It ignores local rebuilds unless you pass
`--use-build`. The packer reads Perl::Standalone::Native from the CPAN installation.
The packer uses the bundled HTTP::Tiny fork by default.

```sh
cpm install -L native-build/deps --top-level-phase runtime
export PERL5LIB="$PWD/native-build/deps/lib/perl5${PERL5LIB:+:$PERL5LIB}"
perl develop/fatpack-native.pl >native-build/native-get.pl
perl native-build/native-get.pl --check
```

Repeat `--target` to include just the platforms you use. For example,
to ship a single script for Apple silicon and 64-bit Linux on x86 and ARM:

```sh
perl develop/fatpack-native.pl --target darwin_arm64 --target linux_amd64 \
    --target linux_arm64 >native-build/native-get.pl
```

With `--use-build`, the packer reads only the images in
`native-build/lib/Perl/Standalone/TLS/Native/Images/`. It includes all
available builds unless you select specific targets.

To test the checked-in images without packing a script, run
`perl -Ilib eg/native-get.pl --check`.

## Build the five-target script with GitHub Actions

For a trusted revision, run [CI](../.github/workflows/ci.yaml) manually
with `native_bundle` selected. While macOS runners are disabled, CI rebuilds
the Linux and Windows libraries and uses the two checked-in macOS images.
The Linux and Windows runners check the SHA-256 of the same script, run
its startup self-test and exercise verified HTTPS against the loopback
fixture. Rebuild and test macOS images locally when changing native code.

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
platform linker and inspection tools. Install Perl::Standalone::Native from CPAN
and put its `perl-standalone-native` command on `PATH`. Go 1.18 or later runs
the offline HTTPS fixture. Use `--use-build` and put `native-build/lib`
first on the module path to test a new image without overwriting the
checked-in set.

```sh
cpm install -L native-build/deps --top-level-phase runtime
export PATH="$PWD/native-build/deps/bin:$PATH"
export PERL5LIB="$PWD/native-build/deps/lib/perl5${PERL5LIB:+:$PERL5LIB}"
perl develop/build-native.pl
target=$(perl -MPerl::Standalone::Native -e 'print Perl::Standalone::Native::target()')
perl develop/embed-native.pl "$target"
perl develop/fatpack-native.pl --use-build --target "$target" >native-build/native-get.pl
perl native-build/native-get.pl --check
prove -Inative-build/lib -Ilib -r t xt
```

To rebuild the full set, run `perl develop/build-native.pl arm64` and
`perl develop/build-native.pl amd64` on both macOS and Linux at the same revision.
The macOS build uses Apple Clang with a macOS 11 deployment target.
Linux cross-builds expect `aarch64-linux-gnu-` or `x86_64-linux-gnu-`
GCC and binutils.

Build the Windows DLL with `perl develop/build-native.pl` on Windows
using a recent 64-bit Strawberry Perl with MinGW-w64 GCC and `objdump`.
Alternatively, run `perl develop/build-native.pl windows_amd64` on Unix
with `x86_64-w64-mingw32-gcc` and `x86_64-w64-mingw32-objdump` on `PATH`.
The DLL links the stack probe from libgcc and imports no DLLs. The
compiler is only needed to rebuild the image.

Collect the five `native-build/tls-*` files in one `native-build/`
directory and package them together.

```sh
perl develop/embed-native.pl darwin_arm64 darwin_amd64 linux_arm64 linux_amd64 windows_amd64
perl develop/fatpack-native.pl --use-build >native-build/native-get.pl
```

The [build script](build-native.pl) compiles multiple source files with
target-specific flags and checks each library against the
[export list](../native/exports.txt). The [embedding step](embed-native.pl) invokes the CLI
once for the complete set. The equivalent packaging command, before
adding the required license notices, is shown below.

```sh
perl-standalone-native --module Perl::Standalone::TLS::Native::Images \
    --output-dir native-build/cli-example \
    --image darwin_arm64=native-build/tls-darwin_arm64 \
    --image darwin_amd64=native-build/tls-darwin_amd64 \
    --image linux_arm64=native-build/tls-linux_arm64 \
    --image linux_amd64=native-build/tls-linux_amd64 \
    --image windows_amd64=native-build/tls-windows_amd64
```

The CLI checks each binary's format and CPU and writes one module per
target. Other target files remain untouched. Use `develop/embed-native.pl`
for distribution so each module includes the BearSSL and sse2neon notices.
The [packer](fatpack-native.pl) combines the TLS modules, selected images,
matching bridges, Native runtime, HTTP::Tiny fork and entry script.
It adds an `@INC` hook that opens each bundled module from memory.
To update the tracked images, copy the verified modules from
`native-build/lib/Perl/Standalone/TLS/Native/Images/` to
`lib/Perl/Standalone/TLS/Native/Images/` and run `prove -l xt/embedded-images.t`.
The distribution archive excludes the native sources and development tools.

To package another program, pass its path as the second argument to
`develop/fatpack-native.pl`. The program must supply any additional
non-core dependencies.

## Initialization

Loading Perl::Standalone::TLS requires Perl::Standalone::Native. Importing the module
or finding a CA bundle leaves the embedded libraries unloaded. The first
connection initializes the libraries and runs the self-tests before
sending ClientHello. Only a successful initialization is cached.

To check the runtime earlier, run this before opening any connections.

```perl
use Perl::Standalone::TLS::Native;
Perl::Standalone::TLS::Native->instance;
```

This call dies on an unsupported platform, a loading error or a failed
self-test. On Linux, pass `'file'` on the first call to skip `memfd_create`
in a sandbox that would terminate the process. Subsequent calls reuse the
same library. Record authentication failures end the connection.

## Shared byte bridge

[Perl::Standalone::Native](https://metacpan.org/pod/Perl::Standalone::Native) owns the
Perl ABI checks, target checks, loading and XSUB. The TLS libraries
contain no Perl symbols. The [Perl adapter](../lib/Perl/Standalone/TLS/Native.pm)
loads one library and binds [named C functions](../native/tls.c) on first use.

```perl
my $lib = Perl::Standalone::Native->load('Perl::Standalone::TLS::Native::Images');
my $seal = $lib->function2('pptls_chacha_seal');
my $sealed = $seal->($key . $nonce . $header, $plaintext);
my $x25519 = $lib->function2('pptls_x25519');
my $secret = $x25519->($private, $peer);
```

Record functions take the key, nonce and header in the first buffer and
the plaintext or tagged ciphertext in the second. The AES bindings select
the key size, direction and CPU path. Key agreement takes separate private
and peer keys. P-256 public key generation uses the single-input binding.
ECDSA verification takes the point and signature together, followed by
a separate digest. The RSA operation takes the exponent and modulus
together, followed by a separate signature.

A successful call returns bytes, including a possible empty string.
An unsuccessful call returns `undef`.
The output buffer must hold 16,401 bytes for a full-size record, including
the inner content type and the 16-byte authentication tag. An undersized
bridge fails the startup self-test even for a small record.

Linux tries a sealed anonymous file first. macOS and the Linux fallback
use a temporary file under `/tmp`. Windows keeps the bridge
and TLS DLLs in separate temporary directories while loaded. The loader
removes the files on normal shutdown of the last interpreter using them.
Verify the provenance of the binaries before packaging them.
An incompatible ABI may crash the interpreter during initialization.

## TLS integration

[CipherSuite.pm](../lib/Perl/Standalone/TLS/CipherSuite.pm) selects the native
record operations for each suite. [Native.pm](../lib/Perl/Standalone/TLS/Native.pm)
uses the same library for X25519 and P-256 public keys and shared secrets, ECDSA
verification and the RSA public-key operation.
The handshake, transcript, key schedule, sequence numbers, record framing
and certificate path validation stay in Perl.

Prefer a small, maintained external implementation with a review history,
a compatible license and documented timing assumptions. Consider writing
a primitive in C only if no suitable external implementation fits.
The [native adapters](../native/crypto/README.md) use selected BearSSL
sources for record protection, key exchange and signature verification.
The image includes portable AES and GHASH as well as CPU-specific paths.
An AEAD call authenticates the whole tag before releasing plaintext.
Startup checks all three suites against known records, including modified
tags, and checks X25519 against RFC 7748. A passing test suite does not
establish constant-time execution or secure erasure of copies in Perl.
See the adapter notes for source revisions, license terms, CPU assumptions
and stack usage.

## Measurements

The [10 MiB download results](../README.md#performance) measure a
five-target script on an Apple M2 running macOS and Perl 5.44.0. Each
figure is the median of 27 samples after one warm-up. The fixture uses
an RSA-2048 chain and a single local root. With 16 KiB writes, native
signature verification reduced new-connection time from 46.83 ms to
24.67 ms. Reused connections took 21.37 ms, previously 21.77 ms.

Starting a fresh Perl process, running the packed `--check` and waiting
for exit took **104.52 ms**. Including a verified 1 KiB loopback GET
took **106.29 ms**. Each startup figure is the median of 15 samples.
The transfer benchmark reports initialization separately so a long-running
process can be compared across requests.

For the earlier Unix and Windows comparisons, see the
[measurements before removing the Perl implementations](https://github.com/skaji/perl-standalone-tls/blob/bff53c1/develop/native.md#measurements).

For a new connection to the Go fixture's `retry-p256` server, the median
1 KiB GET fell from 326.00 ms to 8.52 ms when P-256 key exchange moved
to BearSSL. This separate test used seven requests after a warm-up on
the same Mac, with the fixture root added to the system CA bundle.
The server requests P-256 via HelloRetryRequest and uses a P-256 leaf
under a P-384 intermediate. The initial key share remains X25519.

### Current image sizes

The standalone example is 439,589 bytes with all five targets and
334,837 bytes with the three targets in the example above. Sizes vary
with the compiler, linker and revision.

| Target | TLS library bytes | Compressed Base64 bytes including line breaks |
| --- | ---: | ---: |
| darwin_arm64 | 70,656 | 37,706 |
| darwin_amd64 | 61,784 | 42,440 |
| linux_arm64 | 66,592 | 51,753 |
| linux_amd64 | 83,056 | 52,300 |
| windows_amd64 | 74,752 | 49,430 |

### Reproduce a run

After packing the checked-in images, run these commands from the checkout.
The transfer benchmark uses the checkout's `t/lib/Loopback.pm`. Add
`--no-reference` to omit the IO::Socket::SSL comparison.

```sh
go build -o native-build/fixture develop/server.go
perl develop/fatpack-native.pl lib develop/bench-aesgcm.pl >native-build/bench.pl
perl native-build/bench.pl records 9
perl native-build/bench.pl download 9 --file --fixture native-build/fixture
STANDALONE_TLS_FIXTURE=native-build/fixture perl develop/bench-native-startup.pl 9
```

## Earlier prototypes

The original macOS arm64 experiment replaced only AES-128-GCM receive
processing with OpenSSL EVP. On Perl 5.44.0 a 10 MiB loopback download
took 43.42 ms on a new connection and 10.11 ms on a reused connection.
The static bundle was roughly 4.2 MiB, and Linux builds still depended
on glibc. These figures came from separate runs with a different prototype.
The current script uses no OpenSSL code.
