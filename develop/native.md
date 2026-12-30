# Native TLS libraries

The [Perl adapter](../lib/Perl/Standalone/TLS/Client.pm) talks to a
[Rust library](../native/src/lib.rs) using the two-input byte interface
of Perl::Standalone::Native 0.2.0. The library links rustls, rustls-webpki
and AWS-LC into a single shared object per target. The Perl bridge is a
separate image supplied by Perl::Standalone::Native. No Perl header files
are needed to build the TLS library.

## Pack a script

Install the [runtime dependencies](README.md#runtime-dependencies) before
running these commands from the checkout root.

```sh
mkdir -p native-build
perl develop/fatpack-native.pl >native-build/native-get.pl
perl native-build/native-get.pl --check
prove -lv xt/native-fatpack.t
perl develop/fatpack-native.pl --target darwin_arm64 --target linux_amd64 >native-build/two.pl
```

By default the packer reads all five committed images. Each `--target`
selects a TLS image and its matching bridge. You can supply the HTTP::Tiny
fork's library directory and your entry script as positional arguments,
for example `perl develop/fatpack-native.pl lib my-client.pl >standalone.pl`.
The packer includes the [third-party notices](../THIRD_PARTY_NOTICES).
Add any other dependencies your application needs separately.

The script installs an in-memory Perl module loader. Only the matching
pair of libraries is decompressed. Linux tries memfd first, then a temporary
file. To avoid a prohibited memfd syscall in a sandbox, call
`Perl::Standalone::TLS::Native->instance('file')` before opening a connection.
macOS uses temporary files. Windows keeps its DLLs in private temporary
directories until interpreter shutdown. The loader and Perl ABI constraints
are documented by [Perl::Standalone::Native](https://github.com/skaji/perl-standalone-native).

## Connection ownership

Perl owns the TCP socket, deadlines and any plaintext waiting for the
caller. rustls owns the handshake, key schedule, traffic keys, records,
alerts and certificate verification. An opaque 16-byte random handle
selects a connection in a thread-local Rust map. No native pointer or TLS
traffic secret is exposed to Perl. There is no process-wide lock held
across a fork.

The wrapper checks the originating process and thread before socket I/O
and reuse. A forked child can drop the inherited handle in its own address
space. Perl interpreter clones skip the client object. A fatal error drops
the client, invalidates the socket wrapper and discards unread application
data. Ordinary destruction removes the handle. Global destruction avoids
calling a potentially unloaded DLL. Native memory is also reclaimed when
the thread or process exits. Dropping an object cannot guarantee erasure
of all temporary data, including HTTP plaintext.

## Byte interface

`pptls_v1` accepts a command byte string, a separate payload and a caller-owned
output buffer. The bridge supplies 16,401 bytes. Zero in the first output
byte means success, one means an error message follows. A bridge error or
caught panic returns `SIZE_MAX`. Rust does not retain borrowed buffers or
call into Perl. Integers in the protocol are unsigned and big-endian.

| Command | Command suffix | Payload | Success result |
| --- | --- | --- | --- |
| V | empty | empty | Check SHA-256 and request random bytes |
| N | 16-bit suite filter and ASCII hostname | PEM roots | New handle. Zero permits all configured suites. |
| F | handle and 32-bit offset | Received TLS bytes | Next offset, three flag bytes and up to 16 KiB of plaintext |
| D | handle | empty | Up to 16 KiB of queued TLS output |
| W | handle | At most 16 KiB of application data | Queue application data |
| S | handle | empty | 16-bit cipher suite and 16-bit group |
| C | handle | empty | Queue close_notify |
| X | handle | empty | Drop the connection |

F reports handshake completion, peer close_notify and whether more
plaintext is buffered. Pass the same scalar again with the returned
offset until all input and queued plaintext are consumed. Drain D until
empty after each operation. The Perl client tracks only outer record
boundaries to keep partial records out of the HTTP connection pool. It
passes all input to rustls for parsing and authentication.

## Certificate policy

The caller selects a PEM file. Each connection constructs a fresh root
store and rejects a bundle with no usable anchor. The standard rustls
verifier checks the server identity, chain, time and handshake signature.
No custom certificate verifier or insecure fallback is installed. Only
TLS 1.3 is compiled in. We offer HTTP/1.1, disable resumption and send
no client credentials. The client does not fetch intermediate certificates
or perform general revocation checks.

The migration changes which certificates can pass. The old verifier's
RSA size ceiling, Key Usage checks and rejection of TLS Feature extensions
are no longer separate local policy. Do not assume Must-Staple enforcement.
The pinned webpki release has its own eight eMudhra distrust entries applied
during path validation. The old client rejected a blocked key anywhere
in the peer list, including unused certificates. See the [webpki
source](https://docs.rs/crate/rustls-webpki/0.103.17/source/src/verify_cert.rs)
and [rustls configuration](../native/src/lib.rs). Review these policies
when updating the lockfile.

## Build and verify

The reference builds use Rust 1.101.0 and [Cargo.lock](../native/Cargo.lock).
The `small` profile uses size optimization, LTO, one codegen unit and symbol
stripping. Panic unwinding stays enabled so the adapter can catch Rust
panics at the FFI boundary. Build tools include a C compiler for AWS-LC.

- [Linux release builds](linux.md) use Zig with a glibc 2.17 target for
  both architectures. A plain host build may require newer glibc symbols.
- [Windows release builds](windows.md) use MinGW-w64 and NASM on Linux.
  Copy the resulting DLL to `native-build/tls-windows_amd64`.
- On macOS use Xcode Command Line Tools and both Rust targets.

```sh
rustup toolchain install 1.101.0 --profile minimal --target aarch64-apple-darwin,x86_64-apple-darwin
export RUSTUP_TOOLCHAIN=1.101.0
perl develop/build-native.pl darwin_arm64
perl develop/build-native.pl darwin_amd64
otool -L native-build/tls-darwin_*
nm -gjU native-build/tls-darwin_arm64
```

The macOS build sets a deployment target of 11.0, remaps paths, and
asks Apple's linker to strip local and debug symbols before computing
the Mach-O UUID. Removing the UUID itself prevented loading on macOS
27.3.1. Check the UUID with `otool -l` and check the arm64 ad hoc
signature with `codesign --verify`.

For local development, rebuild just the host, generate its module under
`native-build/lib` and exercise that copy.

```sh
target=$(perl -MPerl::Standalone::Native -e 'print Perl::Standalone::Native::target()')
perl develop/build-native.pl "$target"
perl develop/embed-native.pl "$target"
perl develop/fatpack-native.pl --use-build --target "$target" >native-build/native-get.pl
prove -Inative-build/lib -Ilib -r t xt
```

For a release, gather all five reference libraries under `native-build/`.
Use the exact target names below. Review dependencies, sizes and build
provenance before replacing committed modules. Compare a rebuild of the
same sources with `(cd native-build && shasum -a 256 -c ../develop/images.sha256)`.
For a deliberate update, record the digests of the inspected libraries
and commit the manifest alongside the modules.

```sh
perl develop/embed-native.pl darwin_amd64 darwin_arm64 linux_amd64 linux_arm64 windows_amd64
images=Perl/Standalone/TLS/Native/Images
cp native-build/lib/$images/*.pm lib/$images/
(cd native-build && shasum -a 256 tls-darwin_amd64 tls-darwin_arm64 \
    tls-linux_amd64 tls-linux_arm64 tls-windows_amd64) >develop/images.sha256
perl develop/fatpack-native.pl >native-build/native-get.pl
prove -lr t xt
```

`xt/embedded-images.t` decodes all five checked-in modules and compares
the raw bytes with [images.sha256](images.sha256). This catches a stale
or mixed set of images. Trust in the manifest itself depends on the
checkout and the build process.

After a dependency update, inspect `cargo tree --manifest-path native/Cargo.toml --edges normal`
and review the list of shipped licenses in `develop/notices.pl`. Use a
Rust installation with rust-docs, run `cargo fetch --locked --manifest-path native/Cargo.toml`,
then `perl develop/notices.pl >THIRD_PARTY_NOTICES`. Review the resulting
notices and update the sizes and test matrix in the development log.
The CPAN archive excludes the native source and build tools. The tagged
Git checkout contains them.
