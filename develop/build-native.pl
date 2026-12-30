use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use File::Path qw(make_path);
use File::Temp;
use POSIX ();

# Build one target at a time. No Perl headers, libperl or libcrypto.
my $win32 = $^O eq 'MSWin32';
die "Expected Linux, macOS or Windows\n" unless $win32 || $^O eq 'darwin' || $^O eq 'linux';
my $machine = $win32 ? 'x86_64' : (POSIX::uname())[4];
my $host = $machine eq 'x86_64' ? 'amd64'
         : $machine =~ /\A(?:aarch64|arm64)\z/ ? 'arm64' : die "Unknown host CPU\n";
my $arch = shift // $host;
die "Usage: $0 [amd64|arm64|windows_amd64]\n"
    unless !@ARGV && $arch =~ /\A(?:amd64|arm64|windows_amd64)\z/;
my $windows = $win32 || $arch eq 'windows_amd64';
die "Expected Windows AMD64\n" if $windows && $arch eq 'arm64';
$arch = 'amd64' if $windows;
my $darwin = !$windows && $^O eq 'darwin';
my $cpu = $arch eq 'amd64' ? 'x86_64' : $darwin ? 'arm64' : 'aarch64';
my $prefix = $windows && !$win32 ? 'x86_64-w64-mingw32-'
           : !$darwin && $arch ne $host ? "$cpu-linux-gnu-" : '';
my $cc = $ENV{CC} // ($windows || $prefix ? $prefix . 'gcc' : 'cc');
my $dir = File::Temp->newdir;
my $target = $windows ? 'windows_amd64' : $^O . "_$arch";
make_path('native-build');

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

open my $symbols, '<', 'native/exports.txt' or die "Read TLS exports: $!";
chomp(my @expected = <$symbols>);
close $symbols;

my sub inspect ($path) {
    my ($imports, $exports);
    if ($windows) {
        local $ENV{LC_ALL} = 'C';
        my $info = capture($prefix . 'objdump', '-p', $path);
        die "Expected AMD64 DLL" unless $info =~ /file format pei-x86-64/ && $info =~ /^\s+DLL\s*$/m;
        die "Unexpected DLL import: $1" if $info =~ /DLL Name:\s+(\S+)/;
        my ($count) = $info =~ /Export Address Table\s+([0-9a-fA-F]+)\s*$/m;
        die "Unexpected export count" unless defined $count && hex($count) == @expected;
        $exports = join ' ', $info =~ /\b(pptls_\w+)\s*$/mg;
        $imports = '';
    } elsif ($darwin) {
        $exports = capture('nm', '-gjU', $path);
        $exports =~ s/^_//mg;
        my $libs = capture('otool', '-L', $path);
        die "Unexpected library: $libs" if $libs =~ /^\s+(?!\/usr\/lib\/libSystem\.B\.dylib)/m;
        $imports = capture('nm', '-uj', $path);
        $imports =~ s/^dyld_stub_binder\n//mg;
        $imports =~ s/^_//mg;
    } else {
        $exports = capture($prefix . 'nm', '-D', '--defined-only', '-j', $path);
        my $dynamic = capture($prefix . 'readelf', '-dW', $path);
        die "Unexpected dependency: $dynamic" if $dynamic =~ /NEEDED|VERNEED|TEXTREL/;
        $imports = capture($prefix . 'nm', '-D', '-uj', $path);
    }
    die "Unexpected exports: $exports" unless join(' ', sort split ' ', $exports) eq "@expected";
    die "Unexpected imports: $imports" if $imports =~ /\S/;
    say "$path: " . (-s $path) . " bytes, " . scalar(@expected) . " TLS exports";
}

my @platform = $darwin ? ('-arch', $cpu, '-mmacosx-version-min=11.0') : ();
push @platform, '-march=x86-64' if $arch eq 'amd64';
my @flags = (@platform, qw(-O3 -std=c11 -ffreestanding -fno-builtin
    -fno-stack-protector -Wall -Wextra), $windows ? () : qw(-fPIC -fvisibility=hidden),
    $darwin ? '-fno-stack-check' : ());
# MinGW otherwise hashes the temporary output path into the preferred base.
# Keep runtime relocation enabled. No DLL initialization is needed.
my @link = $windows ? ('-shared', '-nostdlib', '-Wl,--entry,0,--no-insert-timestamp,-s',
                        '-Wl,--disable-auto-image-base,--dynamicbase,--nxcompat')
                   : $darwin ? ('-bundle', '-Wl,-dead_strip')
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
my $path = "native-build/tls-$target";
my $binary = $windows ? "$dir/tls.dll" : "$dir/tls";
push @link, '-lgcc' if $windows; # MinGW stack probes for full-size records
run($cc, @flags, 'native/tls.c', @crypto, @link, '-o', $binary);
inspect($binary);
require File::Copy;
File::Copy::copy($binary, $path) or die "Copy $path: $!";
say "Created $path";
