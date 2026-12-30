use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use File::Copy qw(copy);
use Cwd qw(getcwd);
use Perl::Standalone::Native ();

my %triples = (
    darwin_arm64  => 'aarch64-apple-darwin',
    darwin_amd64  => 'x86_64-apple-darwin',
    linux_arm64   => 'aarch64-unknown-linux-gnu',
    linux_amd64   => 'x86_64-unknown-linux-gnu',
    windows_amd64 => 'x86_64-pc-windows-gnu',
);
my $target = shift // Perl::Standalone::Native::target();
die "Usage: $0 [target]\n" if @ARGV || !$triples{$target};
my $triple = $triples{$target};
my $file = $target =~ /^darwin/ ? 'libstandalone_tls.dylib'
         : $target =~ /^windows/ ? 'standalone_tls.dll' : 'libstandalone_tls.so';
my @link;
if ($target =~ /^darwin/) {
    # Remove local symbols before the linker computes the Mach-O UUID.
    @link = ('--', '-C', 'link-arg=-Wl,-x,-S,-reproducible');
    $ENV{MACOSX_DEPLOYMENT_TARGET} = '11.0';
    my $home = $ENV{CARGO_HOME} // "$ENV{HOME}/.cargo";
    my $repo = getcwd();
    $ENV{RUSTFLAGS} = "--remap-path-prefix=$home=/build/cargo --remap-path-prefix=$repo=/build "
        . '-C link-arg=-Wl,-install_name,@rpath/libstandalone_tls.dylib';
    $ENV{CFLAGS} = "-ffile-prefix-map=$home=/build/cargo -ffile-prefix-map=$repo=/build";
}
my $dir = 'native-build/cargo';
my $action = @link ? 'rustc' : 'build';
system('cargo', $action, '--locked', '--profile', 'small', '--target', $triple,
    '--target-dir', $dir, '--manifest-path', 'native/Cargo.toml', @link) == 0 or die "Build failed\n";
my $dest = "native-build/tls-$target";
copy("$dir/$triple/small/$file", $dest) or die "Copy $file: $!";
say "Created $dest (", -s $dest, " bytes)";
