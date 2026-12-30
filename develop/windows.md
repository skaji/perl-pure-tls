# Windows x86-64 image

Build on Linux with a native C compiler, MinGW-w64 for x86-64, NASM, and
Rust. The resulting DLL uses the C ABI through Perl::Standalone::Native.
Only the build host needs the toolchain. At runtime Strawberry Perl
loads the DLL from a private temporary directory and uses the caller's
PEM bundle or Mozilla::CA.

## Cross build

The reference host is Ubuntu 26.10 arm64 with Rust 1.101.0, the
`gcc-mingw-w64-x86-64-posix` package (GCC 16.2), MinGW-w64 headers
13.0.0, GNU binutils 2.47, and NASM 3.01. Run these commands from
the repository root in a clean checkout. The build uses Cargo's
default target directory. Keep the checkout and Cargo home paths free
of spaces.

```sh
rustup toolchain install 1.101.0 --profile minimal --target x86_64-pc-windows-gnu
export RUSTUP_TOOLCHAIN=1.101.0
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="--remap-path-prefix=$CARGO_HOME=/build/cargo --remap-path-prefix=$PWD=/build -C link-arg=-Wl,--no-insert-timestamp,--disable-auto-image-base,--dynamicbase,--nxcompat"
export CFLAGS_x86_64_pc_windows_gnu="-ffile-prefix-map=$CARGO_HOME=/build/cargo -ffile-prefix-map=$PWD=/build"
export SOURCE_DATE_EPOCH=0
cargo build --locked --manifest-path native/Cargo.toml --profile small --target x86_64-pc-windows-gnu
dll=native/target/x86_64-pc-windows-gnu/small/standalone_tls.dll
x86_64-w64-mingw32-objdump -p "$dll"
sha256sum "$dll"
```

The linker options clear the PE timestamp and avoid deriving the
preferred image base from the build path. Dynamic relocation and
non-executable data remain enabled. The compiler options normalize
source paths from Rust and C.

## Verification

Confirm the PE32+ x86-64 DLL exports `pptls_v1` and review the
`DLL Name` entries. Copy the inspected DLL into the image staging area.

```sh
mkdir -p native-build
cp "$dll" native-build/tls-windows_amd64
```

The cross build imported `bcryptprimitives.dll`, `KERNEL32.dll`,
`msvcrt.dll`, `ntdll.dll`, and `api-ms-win-core-synch-l1-2-0.dll`.
The Rust runtime also exports symbols for unwinding. The Perl client
binds only `pptls_v1`.

To compare a fresh build with the checked-in image before updating it,
run this in the same shell.

```sh
perl -Ilib -MPerl::Standalone::TLS::Native::Images::windows_amd64 \
    -MCompress::Zlib -MMIME::Base64 -e '
    my $image = Perl::Standalone::TLS::Native::Images::windows_amd64::image();
    my $bytes = uncompress(decode_base64($image->{data})) // die "Invalid image";
    open my $fh, "<:raw", $ARGV[0] or die $!;
    local $/;
    die "DLL differs from checked-in image\n" unless $bytes eq <$fh>;
    print "DLL matches checked-in image\n";
' "$dll"
```

When updating the image, follow the [packaging instructions](native.md).
The Linux host can check the DLL format, imports, exports and byte
identity. Run the loopback and standalone tests on Windows with 64-bit
Strawberry Perl to verify actual loading and HTTPS.
