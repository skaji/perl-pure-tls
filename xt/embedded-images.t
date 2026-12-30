use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Compress::Zlib qw(uncompress);
use MIME::Base64 qw(decode_base64);

# Always check the committed set, even when testing a host-only rebuild.
use lib 'lib';

open my $symbols, '<', 'native/exports.txt' or die "Read TLS exports: $!";
chomp(my @expected = <$symbols>);
close $symbols;

my @targets = qw(darwin_amd64 darwin_arm64 linux_amd64 linux_arm64 windows_amd64);
my $dir = 'Perl/Standalone/TLS/Native/Images';
is_deeply [sort glob "lib/$dir/*.pm"], [sort map { "lib/$dir/$_.pm" } @targets], 'five checked-in TLS images';
for my $target (@targets) {
    require "$dir/$target.pm";
    my $module = "Perl::Standalone::TLS::Native::Images::$target";
    my $image = $module->can('image')->();
    is $image->{target}, $target, "verify $target";
    my $bytes = uncompress(decode_base64($image->{data}));
    ok length($bytes), "decompress $target";
    for my $symbol (@expected) {
        ok index($bytes, "$symbol\0") >= 0, "$target has $symbol";
    }
    ok $bytes !~ /bridge_v\d+_/, "$target leaves the Perl bridge to Perl::Standalone::Native";

    open my $fh, '<', $INC{"$dir/$target.pm"} or die "Read image module: $!";
    local $/;
    my $source = <$fh>;
    for my $name (qw(bearssl sse2neon)) {
        open my $license, '<', "native/crypto/$name/LICENSE" or die "Read $name license: $!";
        my $notice = <$license>;
        $notice =~ s/^(?=.)/# /mg;
        ok index($source, $notice) >= 0, "$target includes the $name notice";
    }
}

# A partial bundle should contain one matching bridge for each TLS image.
my @selected = qw(darwin_arm64 linux_amd64 linux_arm64);
my @args = map { ('--target', $_) } @selected;
open my $packed, '-|', $^X, 'develop/fatpack-native.pl', @args or die "Run packer: $!";
my @modules;
while (<$packed>) {
    push @modules, $1 if /^\s*\$packed\{'(Perl\/Standalone\/(?:TLS\/Native\/Images\/|Native\/)[^']+)'\}/;
}
ok close($packed), 'pack selected targets';
my @expected_modules = ('Perl/Standalone/Native/Memfd.pm');
for my $target (@selected) {
    push @expected_modules, "$dir/$target.pm", "Perl/Standalone/Native/Bridge/$target.pm";
}
is_deeply [sort @modules], [sort @expected_modules], 'include only selected images, bridges and platform helpers';

done_testing;
