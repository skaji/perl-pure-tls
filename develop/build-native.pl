use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use File::Path qw(make_path);
use File::Temp;
use POSIX ();

# Build one target at a time. No Perl headers, libperl or libcrypto.
my $darwin = $^O eq 'darwin';
die "Expected Linux or macOS\n" unless $darwin || $^O eq 'linux';
my $machine = (POSIX::uname())[4];
my $host = $machine eq 'x86_64' ? 'amd64'
         : $machine =~ /\A(?:aarch64|arm64)\z/ ? 'arm64' : die "Unknown host CPU\n";
my $arch = shift // $host;
die "Usage: $0 [amd64|arm64]\n" unless !@ARGV && $arch =~ /\A(?:amd64|arm64)\z/;
my $cpu = $arch eq 'amd64' ? 'x86_64' : $darwin ? 'arm64' : 'aarch64';
my $prefix = !$darwin && $arch ne $host ? "$cpu-linux-gnu-" : '';
my $cc = $ENV{CC} // ($prefix ? $prefix . 'gcc' : 'cc');
my $dir = File::Temp->newdir;
my $target = "$^O-$arch";
make_path('build');

my sub run (@args) {
    system(@args) == 0 or die "Failed: @args\n";
}

my sub capture (@args) {
    open my $fh, '-|', @args or die "Run @args: $!";
    local $/;
    my $out = <$fh>;
    close $fh or die "Failed: @args\n";
    return $out;
}

my sub inspect ($path) {
    my $imports;
    if ($darwin) {
        my $libs = capture('otool', '-L', $path);
        die "Unexpected library: $libs" if $libs =~ /^\s+(?!\/usr\/lib\/libSystem\.B\.dylib)/m;
        $imports = capture('nm', '-uj', $path);
        $imports =~ s/^dyld_stub_binder\n//mg;
        $imports =~ s/^_//mg;
    } else {
        my $dynamic = capture($prefix . 'readelf', '-dW', $path);
        die "Unexpected dependency: $dynamic" if $dynamic =~ /NEEDED|VERNEED|TEXTREL/;
        $imports = capture($prefix . 'nm', '-D', '-uj', $path);
    }
    my $expected = 'Perl_call_pv Perl_get_sv Perl_sv_2pv_flags Perl_sv_setpvn';
    die "Unexpected imports: $imports" unless join(' ', sort split ' ', $imports) eq $expected;
    say "$path: " . (-s $path) . " bytes, imports $expected";
}

my @platform = $darwin ? ('-arch', $cpu, '-mmacosx-version-min=11.0') : ();
push @platform, '-march=x86-64' if $arch eq 'amd64';
my @flags = (@platform, qw(-O3 -std=c11 -fPIC -ffreestanding -fno-builtin
    -fvisibility=hidden -fno-stack-protector -Wall -Wextra), $darwin ? '-fno-stack-check' : ());
my @link = $darwin ? ('-bundle', '-undefined', 'dynamic_lookup', '-Wl,-dead_strip')
                   : ('-shared', '-nostdlib', '-Wl,-z,now,-z,relro,-z,noexecstack,--build-id=none,-s');

open my $list, '<', 'native/crypto/sources.txt' or die "Read source list: $!";
my @crypto = map { chomp; "native/crypto/$_" } <$list>;
close $list;
# Favor size for key exchange. Record protection dominates long transfers.
for my $source (@crypto) {
    next unless $source =~ m{/ec_c25519_m62\.c\z};
    run($cc, @flags, '-Os', '-c', $source, '-o', "$dir/x25519.o");
    $source = "$dir/x25519.o";
}
for my $name (qw(reverse tls)) {
    my $capacity = $name eq 'tls' ? 16401 : 16385;
    my @bridge;
    for my $abi (qw(single single_wide multi multi_wide)) {
        push @bridge, "$dir/$abi.o";
        run($cc, @flags, "-DENTRY=bridge_v1_${name}_$abi", "-DOUTPUT_CAPACITY=$capacity",
            $abi =~ /^multi/ ? '-DMULTI' : (), $abi =~ /wide$/ ? '-DWIDE' : (),
            '-c', 'native/bridge.c', '-o', $bridge[-1]);
    }
    my $path = "build/$name-$target";
    run($cc, @flags, @link, @bridge, "native/$name.c", $name eq 'tls' ? @crypto : (),
        '-o', "$dir/$name");
    inspect("$dir/$name");
    require File::Copy;
    File::Copy::copy("$dir/$name", $path) or die "Copy $path: $!";
    say "Created $path";
}
