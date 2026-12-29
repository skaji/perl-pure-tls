# Optional native acceleration for a fatpacked TLS client

The goal is to distribute a tool such as cpm as one Perl script that can
download packages over verified HTTPS. Keep the current Perl implementation
available everywhere it works today. Embed small, prebuilt shared objects
to accelerate selected cryptographic operations on supported systems.

This is a proposal. The experiments below ran outside the repository.
The client does not yet ship a native backend.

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

The build machine can use a compiler. The script must carry any native code
it needs. A temporary file at runtime is acceptable. The client still needs
trusted roots for certificate verification. The current Strawberry Perl
exceptions in [the development notes](README.md#scope-of-pure-perl) describe
existing Windows behavior. The initial native targets are Linux and macOS
on amd64 and arm64.

## Implementation goals

### A reusable Perl bridge

Start under `lib/Perl/Pure/TLS/`. Keep binary selection, loading and the
byte-string calling convention independent of TLS so other fatpacked tools
can reuse them. Aim for one binary per OS and CPU architecture across Perl
versions and threaded and non-threaded builds.

Use core `DynaLoader` to register an XSUB. The prototype forwards the
incoming arguments to a Perl helper through `Perl_call_pv`. The helper
collects the bytes in a dynamically scoped package variable. C reads the
input and sets the output through `Perl_get_sv`, `Perl_sv_2pv_flags` and
`Perl_sv_setpvn`. Localizing both variables lets nested calls restore the
outer state. This avoids inspecting Perl's internal structures or calling
an unrelated XSUB to consume the stack mark.

The bridge still depends on Perl's ABI. Reusing the incoming mark for
[the callback](https://perldoc.perl.org/perlcall) is an implementation
assumption. The prototype selects entry points by `usemultiplicity` and
the return type of `Perl_call_pv`, which changed from I32 to SSize_t in
Perl 5.40. Test new Perl releases before enabling binaries for them.
An ABI mismatch can crash the interpreter before Perl can catch an error.

### Loading embedded binaries

* Establish a portable baseline with a securely created temporary file
  and [DynaLoader](https://perldoc.perl.org/DynaLoader). Test cleanup,
  unwritable directories and filesystems that prohibit executable mappings.
* On Linux, investigate an anonymous memory file via
  [memfd_create](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
  where system policy permits it.
* On macOS, investigate alternatives to extraction. Apple's
  [dyld implementation](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldAPIs.cpp#L3444-L3496)
  writes a temporary file even for a memory image passed to NSLinkModule.

A Perl scalar filehandle alone does not provide the OS path expected by
DynaLoader. Loading directly from a fatpacked script remains untested.

### Native cryptographic primitives

Keep the TLS state machine, record framing and certificate policy in Perl.
Start with AES-GCM record protection through [CipherSuite.pm](../lib/Perl/Pure/TLS/CipherSuite.pm).
Keep authentication and decryption together. Release plaintext only after
successful authentication. Consider ChaCha20-Poly1305, X25519 and P-256
key exchange next.

Prefer an existing, independently reviewed implementation that can be
vendored with minimal changes. Check its license, review history, upstream
maintenance, timing properties and supported CPUs. Write our own C
implementation only if no suitable external implementation fits.

* Keep the computation independent of libc. Inspect the final shared
  object's dependencies, undefined symbols and symbol versions. Compilers
  can introduce library calls even when the source contains none.
* Measure the size of each binary and the total increase in the fatpacked
  script after encoding all targets. Include startup time in comparisons.
* Run published vectors, compare against the Perl implementation and test
  malformed inputs, failed authentication and key changes.

Native code can help with constant-time comparisons and secret-dependent
arithmetic. Review the compiled code and data handling across the bridge.
Passing vectors alone cannot establish timing safety or production readiness.
For optional acceleration, keep the Perl path available when native code
is unavailable. If a caller requires a native security property, fail
explicitly instead of silently falling back. Never retry failed authentication
with another backend.

## What the prototypes established

* **Perl compatibility.** One macOS arm64 bundle passed on threaded and
  non-threaded builds of every stable Perl series from 5.24 through 5.44,
  plus system Perl 5.34.1. The Linux arm64 build passed on Perl 5.42.3.
  Checks included repeated calls, nested calls, exceptions and invalid tags.
* **libc independence.** One Linux arm64 shared object ran on glibc Perl
  5.42.3 and musl Perl 5.40.4. It reversed bytes and imported only the four
  Perl symbols above. Repeat this test with the chosen cryptographic code.
* **Throughput.** Replacing only AES-128-GCM receive processing in the
  [loopback download benchmark](README.md#benchmark-aes-gcm) gave the
  following medians on macOS arm64, Perl 5.44.0, with 10 MiB downloads
  and 16 KiB server writes. The rows came from separate runs.

| Receive implementation | Samples | New connection | Reused connection |
| --- | ---: | ---: | ---: |
| Pure Perl | 5 | 270.38 ms | 233.50 ms |
| Native via Perl_call_pv | 9 | 43.42 ms | 10.11 ms |

The speed experiment used OpenSSL's EVP implementation as a benchmark.
Static linking still produced a roughly 4.2 MiB macOS bundle and a Linux
build with glibc dependencies. The next milestone is to repeat the benchmark
with a small OpenSSL-free implementation loaded from a single script.
