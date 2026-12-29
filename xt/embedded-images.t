use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Compress::Zlib qw(uncompress);
use Digest::SHA qw(sha256_hex);
use MIME::Base64 qw(decode_base64);

# Always check the committed set, even when testing a host-only rebuild.
use lib 'lib';
use Perl::Pure::TLS::Native::Images ();

my $images = Perl::Pure::TLS::Native::Images::images();
is_deeply [sort keys $images->%*], [qw(darwin-amd64 darwin-arm64 linux-amd64 linux-arm64)],
    'the checked-in module covers all four targets';

for my $target (sort keys $images->%*) {
    my ($digest, $encoded) = $images->{$target}->@*;
    my $bytes = uncompress(decode_base64($encoded));
    ok length($bytes), "decompress $target";
    is sha256_hex($bytes // ''), $digest, "verify $target";
}

done_testing;
