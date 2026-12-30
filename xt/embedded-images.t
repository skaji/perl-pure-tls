use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Digest::SHA qw(sha256_hex);
use Compress::Zlib qw(uncompress);
use MIME::Base64 qw(decode_base64);

# Always check the committed set, even when testing a host-only rebuild.
use lib 'lib';

open my $manifest, '<', 'develop/images.sha256' or die "Read image digests: $!";
my %expected;
while (<$manifest>) {
    /\A([0-9a-f]{64})  tls-(\w+)\s*\z/ or die "Invalid digest entry: $_";
    $expected{$2} = $1;
}
close $manifest;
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
    is sha256_hex($bytes), $expected{$target}, "$target matches the build manifest";
    ok index($bytes, "pptls_v1\0") >= 0, "$target has the TLS entry point";
    ok $bytes !~ /bridge_v\d+_/, "$target leaves the Perl bridge to Perl::Standalone::Native";
    ok $bytes !~ m{/Users/[^/]+/\.cargo/}, "$target omits local Cargo home";
}

# A partial bundle should contain one matching bridge for each TLS image.
my @selected = qw(darwin_arm64 linux_amd64 linux_arm64);
my @args = map { ('--target', $_) } @selected;
open my $packed, '-|', $^X, 'develop/fatpack-native.pl', @args or die "Run packer: $!";
my (@modules, $licenses);
while (<$packed>) {
    $licenses = 1 if /^# Third-party notices for the compiled TLS libraries/;
    push @modules, $1 if /^\s*\$packed\{'(Perl\/Standalone\/(?:TLS\/Native\/Images\/|Native\/)[^']+)'\}/;
}
ok close($packed), 'pack selected targets';
ok $licenses, 'carry third-party notices into restricted bundles';
my @expected_modules = ('Perl/Standalone/Native/Memfd.pm');
for my $target (@selected) {
    push @expected_modules, "$dir/$target.pm", "Perl/Standalone/Native/Bridge/$target.pm";
}
is_deeply [sort @modules], [sort @expected_modules], 'include only selected images, bridges and platform helpers';

done_testing;
