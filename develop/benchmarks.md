# Local HTTPS benchmarks

Use [bench.pl](bench.pl) to compare short requests, downloads and the cost
of starting a standalone script. It talks to the [Go fixture](server.go)
on loopback with a temporary CA bundle. Each response is checked, and a
server-generated connection ID confirms that keep-alive worked. The two
download endpoints flush every 4 or 16 KiB.

## Run from the checkout root

Use the same Perl and Go versions for each build. Put Perl::Standalone::Native
on Perl's search path before packing. Use absolute paths in `PERL5LIB` so
the baseline can use the same modules in a temporary directory. Set
`STANDALONE_TLS_FIXTURE` to reuse the Go server binary across runs.

```sh
mkdir -p native-build
go build -o native-build/fixture develop/server.go
export STANDALONE_TLS_FIXTURE="$PWD/native-build/fixture"
perl -Ilib develop/bench.pl https 9

perl develop/fatpack-native.pl >native-build/native-get.pl
perl -Ilib develop/bench.pl startup 7
target=$(perl -MPerl::Standalone::Native -e 'print Perl::Standalone::Native::target()')
perl develop/fatpack-native.pl --target "$target" >native-build/host.pl
perl -Ilib develop/bench.pl startup 7 native-build/host.pl
```

Both modes discard one warm-up per row and report the median. The sample
count defaults to nine.

* `https` loads the modules directly. Each new-connection sample starts
  with a fresh HTTP::Tiny client. Timing includes TCP setup, certificate
  verification and the HTTP exchange. A reused connection is opened
  before timing. Short responses use `get`. Downloads use `mirror` to a
  temporary file and include the final rename. Byte checks and file removal
  happen outside the timed section.
* `startup` launches a fresh Perl process for each sample and downloads
  1 KiB. Wall time includes interpreter startup, script loading, TLS setup,
  the HTTP exchange and process exit. On macOS and Linux with GNU time,
  the script also measures peak resident memory with `/usr/bin/time`.
  This includes the entire client process. The Go server runs separately.

## Repeat the pre-migration baseline

Use the same benchmark driver and fixture as above. Set `old` to an empty
directory. The release archive omits the example and packer, so retrieve
those separately.

```sh
old=$(mktemp -d)
git archive 9ae40d3 | tar -xf - -C "$old"
mkdir "$old/eg" "$old/develop"
git show 9ae40d3:eg/native-get.pl >"$old/eg/native-get.pl"
git show 9ae40d3:develop/fatpack-native.pl >"$old/develop/fatpack-native.pl"
(cd "$old" && perl develop/fatpack-native.pl >all.pl)
(cd "$old" && perl develop/fatpack-native.pl --target "$target" >host.pl)
perl -I"$old/lib" develop/bench.pl https 9
perl develop/bench.pl startup 7 "$old/all.pl"
perl develop/bench.pl startup 7 "$old/host.pl"
```

## Migration measurements

An Apple M2 running macOS 27.3.1, Perl 5.44.0, Perl::Standalone::Native
0.2.0 and Go 1.27.5 ran both versions against the same fixture binary.
Both negotiated TLS_AES_128_GCM_SHA256. These loopback timings describe
this machine and the fixture's short certificate chain. Network latency
and a larger trust store can change the relative costs.

The table shows the median of three batches of nine requests for each
case. The second batch tested rustls first to vary the order.

| Request | 9ae40d3, new | rustls, new | 9ae40d3, reused | rustls, reused |
| --- | ---: | ---: | ---: | ---: |
| Short GET | 2.992 ms | 1.858 ms | 0.192 ms | 0.171 ms |
| 10 MiB, 4 KiB writes | 34.858 ms | 22.994 ms | 31.698 ms | 21.088 ms |
| 10 MiB, 16 KiB writes | 24.829 ms | 20.906 ms | 21.933 ms | 19.030 ms |

Starting a new process for one small request costs more with the larger
standalone script. Startup varied more than in-process transfers, so each
entry below uses the median of seven batches of seven launches, alternating
which version ran first. RSS is the median of the corresponding per-batch
peak RSS measurements.

| Packed targets | 9ae40d3, startup + GET | rustls, startup + GET | 9ae40d3, RSS | rustls, RSS |
| --- | ---: | ---: | ---: | ---: |
| macOS arm64 | 107.70 ms | 160.48 ms | 18.61 MiB | 24.33 MiB |
| All five | 106.54 ms | 148.33 ms | 18.88 MiB | 28.30 MiB |

The rustls script was 1,156,726 bytes for macOS arm64 and 5,732,838 bytes
for all five targets. Including only the host saved about 4 MiB of peak
RSS. Startup times were noisy on this shared machine. For rustls, batch
medians ranged from 136 to 231 ms for the host and 142 to 239 ms for all
five targets. The timing difference between these package sizes is
inconclusive.
