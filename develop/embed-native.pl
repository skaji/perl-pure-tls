use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use File::Path qw(make_path);
use File::Temp ();

die "Usage: $0 darwin_arm64 [linux_amd64 ...]\n" unless @ARGV;
open my $symbols, '<', 'native/exports.txt' or die "Read TLS exports: $!";
chomp(my @expected = <$symbols>);
close $symbols;

my @images;
for my $target (@ARGV) {
    die "Bad target $target\n" unless $target =~ /\A(?:(?:linux|darwin)_(?:arm64|amd64)|windows_amd64)\z/;
    my $file = "native-build/tls-$target";
    # Catch stale or unrelated libraries collected from other build hosts.
    # The build checks the actual exports. The CLI checks format and CPU.
    open my $fh, '<:raw', $file or die "Read $file: $!";
    local $/;
    my $bytes = <$fh> // '';
    for my $symbol (@expected) {
        die "Missing $symbol in $file\n" if index($bytes, "$symbol\0") < 0;
    }
    push @images, '--image', "$target=$file";
}

# Package the libraries together. Add the required notices before making
# each module available to tests, the fatpacker or a distribution update.
my $dir = 'native-build/lib/Perl/Standalone/TLS/Native/Images';
make_path($dir);
my $tmp = File::Temp->newdir(DIR => 'native-build');
system($^X, '-S', 'perl-standalone-native', '--module', 'Perl::Standalone::TLS::Native::Images',
    '--output-dir', "$tmp", @images) == 0
    or die "Failed to package TLS images with perl-standalone-native\n";

my $notices = '';
for my $file (qw(native/crypto/bearssl/LICENSE native/crypto/sse2neon/LICENSE)) {
    open my $in, '<:raw', $file or die "Read $file: $!";
    local $/;
    my $license = <$in>;
    die "Empty license: $file" unless length $license;
    $license =~ s/^(?=.)/# /mg;
    $notices .= "\n# $file\n$license";
}
for my $target (@ARGV) {
    my $path = "$tmp/Perl/Standalone/TLS/Native/Images/$target.pm";
    open my $out, '>>:raw', $path or die "Open $path: $!";
    print {$out} $notices or die "Write $path: $!";
    close $out or die "Close $path: $!";
    rename $path, "$dir/$target.pm" or die "Replace $dir/$target.pm: $!";
    say "Created $dir/$target.pm";
}
