use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Compress::Zlib qw(uncompress);
use Digest::SHA qw(sha256_hex);
use MIME::Base64 qw(decode_base64);

# Always check the committed set, even when testing a host-only rebuild.
use lib 'lib';
use Perl::Standalone::TLS::Native::Images ();

open my $symbols, '<', 'native/exports.txt' or die "Read TLS exports: $!";
chomp(my @expected = <$symbols>);
close $symbols;

my $images = Perl::Standalone::TLS::Native::Images::images();
is_deeply [sort keys $images->%*], [qw(darwin-amd64 darwin-arm64 linux-amd64 linux-arm64 windows-amd64)],
    'the checked-in module covers all five targets';

for my $target (sort keys $images->%*) {
    my ($digest, $encoded) = $images->{$target}->@*;
    my $bytes = uncompress(decode_base64($encoded));
    ok length($bytes), "decompress $target";
    is sha256_hex($bytes // ''), $digest, "verify $target";
    for my $symbol (@expected) {
        ok index($bytes, "$symbol\0") >= 0, "$target has $symbol";
    }
    ok $bytes !~ /bridge_v\d+_/, "$target leaves the Perl bridge to Perl::Standalone::Native";
}

open my $fh, '<', $INC{'Perl/Standalone/TLS/Native/Images.pm'} or die "Read image module: $!";
local $/;
my $source = <$fh>;
for my $name (qw(bearssl sse2neon)) {
    open my $license, '<', "native/crypto/$name/LICENSE" or die "Read $name license: $!";
    my $notice = <$license>;
    $notice =~ s/^(?=.)/# /mg;
    ok index($source, $notice) >= 0, "include the $name notice";
}

done_testing;
