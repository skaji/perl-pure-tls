# Linux release images

The two Linux libraries are Rust `cdylib` files for glibc 2.17 or later.
The release build targets glibc 2.17 to avoid picking up newer symbols
from the build machine's libc. Both rustls and AWS-LC are included.
Perl loads the result in its own process, so the library uses the system C
runtime for allocation, threads and other OS services. No separate Rust
runtime, libgcc_s, libssl or libcrypto is required by these images. There is
no musl build.

## Build both architectures

Use a clean checkout on Linux with a host C compiler, GNU binutils, rustup,
Python and a virtual environment. The reference host was Ubuntu 26.10 arm64.
Run these commands from the repository root with no spaces in the paths.
Zig supplies the cross compiler, linker and glibc target definitions. A
native build against a recent host sysroot can raise the minimum glibc version.

```sh
set -eu
rustup toolchain install 1.101.0 --profile minimal \
    --target aarch64-unknown-linux-gnu,x86_64-unknown-linux-gnu
export RUSTUP_TOOLCHAIN=1.101.0
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_TARGET_DIR="$PWD/native/target"
python3 -m venv native-build/zig
. native-build/zig/bin/activate
python -m pip install 'cargo-zigbuild==0.25.1' 'ziglang==0.15.2'
cargo-zigbuild --version
python -m ziglang version

export SOURCE_DATE_EPOCH=0
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="--remap-path-prefix=$PWD=/build --remap-path-prefix=$CARGO_HOME=/cargo"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
export CFLAGS_aarch64_unknown_linux_gnu="-ffile-prefix-map=$PWD=/build -ffile-prefix-map=$CARGO_HOME=/cargo"
export CFLAGS_x86_64_unknown_linux_gnu="$CFLAGS_aarch64_unknown_linux_gnu"

for arch in arm64 amd64; do
    case "$arch" in
        arm64) triple=aarch64-unknown-linux-gnu ;;
        amd64) triple=x86_64-unknown-linux-gnu ;;
    esac
    cargo zigbuild --manifest-path native/Cargo.toml --locked \
        --profile small --target "$triple.2.17"
    so="$CARGO_TARGET_DIR/$triple/small/libstandalone_tls.so"
    test "$(nm -D --defined-only -j "$so")" = pptls_v1
    readelf -dW "$so" | grep NEEDED
    versions=$(readelf -VW "$so" | grep -oE 'GLIBC_[0-9.]+' | sort -Vu)
    printf '%s\n' "$versions"
    test -n "$versions"
    test "$(printf '%s\n' "$versions" GLIBC_2.17 | sort -V | tail -1)" = GLIBC_2.17
    sha256sum "$so"
    cp "$so" "native-build/tls-linux_$arch"
done
```

Review the dependency list before embedding. The reference builds require
`libc.so.6`, `libpthread.so.0`, `libdl.so.2` and their architecture's
dynamic loader. Both export only `pptls_v1` and require symbol versions no
newer than `GLIBC_2.17`. Inspect the actual version requirements after
updating the compiler, target or dependencies.

During the migration, two clean builds in different checkout directories
on the same machine produced identical bytes for each architecture. To
check a rebuild against the committed modules, run the following before
copying anything into `lib/`.

```sh
perl -Ilib -MCompress::Zlib -MMIME::Base64 -e '
    for my $target (qw(linux_arm64 linux_amd64)) {
        require "Perl/Standalone/TLS/Native/Images/$target.pm";
        my $module = "Perl::Standalone::TLS::Native::Images::$target";
        my $image = $module->can("image")->();
        my $bytes = uncompress(decode_base64($image->{data})) // die "Corrupt $target";
        open my $fh, "<:raw", "native-build/tls-$target" or die "$target $!";
        local $/;
        die "Different $target image\n" unless $bytes eq <$fh>;
        print "$target matches\n";
    }
'
```

## Test the staged images

With Perl::Standalone::Native on the module path and Go available, run
the following on each target architecture. The generated modules take
precedence over the checked-in images.

```sh
perl develop/embed-native.pl linux_arm64 linux_amd64
prove -Inative-build/lib -Ilib -r t xt/http-tiny.t
```

We verified the glibc 2.17 baseline on native amd64 and arm64 hosts
with recent kernels. We ran conda-forge Perl 5.32.1 under the loader
and libraries from CentOS 7.9's `glibc-2.17-317.el7` with `LD_BIND_NOW=1`.
All 221 tests in `t/` passed on each host. The five-target script also
passed its startup check, fetched a verified HTTPS response and rejected
an untrusted chain and a hostname mismatch before sending HTTP data.
The Perl interpreter and its extensions must also support the host libc.

For the migration, these tests also ran against Debian 9.13's Perl
5.24.1 and glibc 2.24. The arm64 interpreter ran directly on the
arm64 Linux kernel. The amd64 interpreter ran under QEMU user mode.
Each used its own glibc loader, libraries and Perl core modules. A
separate arm64 Go fixture served both. The five-target standalone script
passed its startup check and fetched a verified HTTPS response on both
architectures. An untrusted chain and a hostname mismatch each stopped
the request before any HTTP data reached the server. This exercise
covers an older glibc userland on a recent kernel.
