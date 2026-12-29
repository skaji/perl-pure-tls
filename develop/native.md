# Native acceleration for a fatpacked TLS client

The [example](../eg/native-get.pl) can now ship as one Perl script with
prebuilt images for Linux and macOS on amd64 and arm64. It uses the
[HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny) and the same verified
TLS client as the [regular example](../eg/get.pl). Both automatically try
native acceleration. The library also works directly from a checkout.

**Experimental.** An incompatible native image can crash Perl. Neither
the client nor this integration has had an independent security audit.
Do not use it to protect sensitive data.

## User experience

| Priority | Goal |
| --- | --- |
| Must | Require only Perl core modules from the user's environment. |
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

Only copy `build/native-get.pl` to the target machine. No companion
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

The [image module](../lib/Perl/Pure/TLS/Native/Images.pm) contains all four
targets. The default packer uses this module even when a previous build
is present. Set `http` to the HTTP::Tiny fork's `lib` directory.

```sh
http=../HTTP-Tiny/lib
mkdir -p build
perl develop/fatpack-native.pl "$http" >build/native-get.pl
perl build/native-get.pl --native --check
```

The packer uses only Perl core modules. To test the checked-in backend
without packing a script, run `perl -Ilib -I"$http" eg/native-get.pl --native --check`.

## Rebuild all four targets with GitHub Actions

For a trusted revision, run [CI](../.github/workflows/ci.yaml) manually
with `native_bundle` selected. Each native runner builds and tests its own
images. A single job then packages them with the pinned HTTP::Tiny fork.
All four runners check the SHA-256 of that same script, run its startup
self-test and exercise verified HTTPS against the loopback fixture.

```sh
gh workflow run ci.yaml --ref main -f native_bundle=true
# After the run succeeds, replace RUN_ID with its numeric ID.
gh run download RUN_ID -n native-get -D build/ci
shasum -a 256 build/ci/native-get.pl
```

Compare the digest with the run summary before use. The `native-get`
artifact contains only the experimental script and expires after seven
days. This is a development build. A matching digest checks the transfer
and does not authenticate the build environment.

## Rebuild from source

Use a trusted checkout on a build machine with Perl, a C compiler, the
platform linker and inspection tools. Go 1.18 or later runs the offline
HTTPS fixture. Use `--use-build` and put `build/lib` first on the module
path to test a new image without overwriting the checked-in set.

```sh
http=../HTTP-Tiny/lib
perl develop/build-native.pl
target=$(perl -Ilib -MPerl::Pure::TLS::Native::Bridge -e 'print Perl::Pure::TLS::Native::Bridge::target()')
perl develop/embed-native.pl "$target"
perl develop/fatpack-native.pl --use-build "$http" >build/native-get.pl
perl build/native-get.pl --native --check
PURE_TLS_TEST_NATIVE=1 prove -Ibuild/lib -Ibuild/test -Ilib -I"$http" -r t xt
```

For all four targets, run `perl develop/build-native.pl arm64` and
`perl develop/build-native.pl amd64` on **each** OS at the same revision.
The macOS build uses Apple Clang with a macOS 11 deployment target.
Linux cross-builds expect `aarch64-linux-gnu-` or `x86_64-linux-gnu-`
GCC and binutils. Bring the resulting `build/tls-*` and `build/reverse-*`
files together under one `build/` directory. Then run the following.

```sh
perl develop/embed-native.pl darwin-arm64 darwin-amd64 linux-arm64 linux-amd64
perl develop/fatpack-native.pl --use-build "$http" >build/native-get.pl
```

The [embedding step](embed-native.pl) checks the object format, CPU and
entry point names, compresses each binary separately, encodes it with
Base64 and includes the license notices. The [packer](fatpack-native.pl)
combines the TLS modules, the selected `Images.pm`, the fork's
`HTTP/Tiny.pm` and the entry script.
It adds an `@INC` hook that opens each bundled module from memory.
The reverse-bytes test image stays in `build/test`. To update the tracked
module, copy the verified four-target `build/lib/Perl/Pure/TLS/Native/Images.pm`
to `lib/Perl/Pure/TLS/Native/Images.pm` and run `prove -l xt/embedded-images.t`.
The distribution archive excludes the native sources and development tools.

To package another program, pass its path as the second argument to
`develop/fatpack-native.pl`. The program must supply any additional
non-core dependencies.

## Select the backend

No setup is required. The first TLS connection tries the native backend
once per interpreter. On an unsupported platform or an initialization
error, subsequent connections use Perl without repeating the probe.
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

## Reusable byte bridge

[Bridge.pm](../lib/Perl/Pure/TLS/Native/Bridge.pm) and
[bridge.c](../native/bridge.c) know only about byte strings.
The [reverse operation](../native/reverse.c) demonstrates the interface
without TLS. A trusted image set maps each target to a SHA-256 digest and
encoded content. `Bridge->load($operation, $images)` returns a callable
that takes one byte string and returns bytes on success or `undef` on
operation failure. An empty string is a successful result. The C
[transform](../native/bridge.h) receives the input length and output capacity.

* The loader checks the Perl version, integer widths, byte order and
  platform. It accepts the 64-bit little-endian targets above with stable
  Perl series 5.24 through 5.44. It declines taint mode and builds that
  advertise `-DPERL_RC_STACK` in `ccflags`. Test newer releases before
  widening the gate. The digest detects packaging errors. It cannot
  authenticate an untrusted script.
* On Linux the loader first attempts a sealed, close-on-exec
  [anonymous file](https://man7.org/linux/man-pages/man2/memfd_create.2.html).
  It checks the executable's ELF header before using an architecture-specific
  syscall number. It respects [non-executable memfd policy](https://docs.kernel.org/userspace-api/mfd_noexec.html).
  The descriptor remains open because the dynamic linker may cache
  `/proc/self/fd/N` by name. A worker thread uses a unique file instead
  because its interpreter can exit before the process. A sandbox that kills
  a process on a forbidden syscall requires selecting `'file'` or Perl up front.
* macOS and the Linux fallback use a private `File::Temp` file under
  root-owned `/tmp`. A group- or world-writable parent must have the sticky
  bit. The handle leaves scope immediately after loading, including on
  errors. Read-only and `noexec` mounts can prevent this path from working.
  Apple's [dyld source](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldAPIs.cpp)
  also writes a temporary file for memory images passed to `NSLinkModule`.
* Core [DynaLoader](https://perldoc.perl.org/DynaLoader) installs the XSUB.
  It forwards its incoming argument to a [Perl callback](https://perldoc.perl.org/perlcall)
  through `Perl_call_pv`. Two dynamically localized scalars carry input
  and output through `Perl_get_sv`, `Perl_sv_2pv_flags` and `Perl_sv_setpvn`.
  This lets nested calls restore the outer values without dereferencing
  interpreter structures.

One image contains four entry points for each operation, selected by
`usemultiplicity` and the change in `Perl_call_pv`'s return type from
`I32` to `SSize_t` in Perl 5.40. Reusing the incoming stack mark remains
an implementation assumption. A startup self-test cannot catch a fatal
ABI mismatch. The build checks the actual undefined symbols and shared
library dependencies. Linux builds link without libc. macOS uses the
system loader and libSystem.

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

Medians in milliseconds from nine timed samples after one warm-up.
All three systems used the same four-target images. The loopback benchmark
verified the server certificate and downloaded 10 MiB to a temporary file
with 16 KiB server writes, using TLS_AES_128_GCM_SHA256. The timed transfer
starts after loading the backend. New connections include the handshake.

| System | Perl | New, Perl | New, native | Reused, Perl | Reused, native |
| --- | --- | ---: | ---: | ---: | ---: |
| macOS arm64 | 5.44.0 | 282.14 | 35.35 | 246.72 | 17.05 |
| Linux arm64 | 5.42.3 | 358.38 | 31.06 | 317.49 | 14.41 |
| Linux amd64 | 5.40.1 | 818.95 | 77.60 | 693.93 | 42.92 |

For a short-lived tool, process startup matters. The following medians
include launching Perl and exiting, either with `--check` or with a single
verified 1 KiB GET. Each sample starts a new process. On this Mac the
temporary-image load outweighed the handshake savings for one small GET.

| System | Startup, Perl | Startup, native | GET, Perl | GET, native |
| --- | ---: | ---: | ---: | ---: |
| macOS arm64 | 37.78 | 71.10 | 72.95 | 89.18 |
| Linux arm64 | 31.50 | 34.54 | 66.38 | 52.75 |
| Linux amd64 | 102.19 | 111.55 | 173.98 | 146.28 |

The local four-target example is 347,899 bytes including the header
with source and license information. The generated image module contributed
121,325 bytes after packing, including the license notices and module
wrapper. These sizes vary with compiler, linker and revisions.

| Target | Raw bytes | Compressed Base64 bytes including line breaks |
| --- | ---: | ---: |
| darwin-arm64 | 68,704 | 24,426 |
| darwin-amd64 | 47,560 | 27,279 |
| linux-arm64 | 66,728 | 32,823 |
| linux-amd64 | 58,688 | 33,512 |

Reproduce from the checkout after packing the checked-in images.

```sh
go build -o build/fixture develop/server.go
perl develop/fatpack-native.pl "$http" develop/bench-aesgcm.pl >build/bench.pl
perl build/bench.pl download 9 16 --file --fixture build/fixture --no-reference
perl build/bench.pl download 9 16 --file --fixture build/fixture --no-reference --native
PURE_TLS_FIXTURE=build/fixture perl develop/bench-native-startup.pl 9
```

The transfer benchmark uses the checkout's `t/lib/Loopback.pm`. The startup
benchmark launches the standalone script. See the [development log](history.md)
for test environments and remaining work.

## Earlier prototypes

The original macOS arm64 experiment replaced only AES-128-GCM receive
processing with OpenSSL EVP. On Perl 5.44.0 a 10 MiB loopback download
took 43.42 ms on a new connection and 10.11 ms on a reused connection.
The static bundle was roughly 4.2 MiB, and Linux builds still depended
on glibc. These figures came from separate runs with a different prototype.
The current script uses no OpenSSL code.
