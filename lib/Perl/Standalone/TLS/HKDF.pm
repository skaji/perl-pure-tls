use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::HKDF;

use Digest::SHA qw(hmac_sha256 hmac_sha384);

# RFC 5869. Digest::SHA takes the HMAC key last.
my sub hmac ($bits) {
    return \&hmac_sha256 if $bits == 256;
    return \&hmac_sha384 if $bits == 384;
    die "Unsupported HKDF hash";
}

sub extract ($salt, $ikm, $bits = 256) {
    check_bytes($salt, $ikm);
    return hmac($bits)->($ikm, $salt);
}

sub expand ($prk, $info, $length, $bits = 256) {
    check_bytes($prk, $info);
    my $hmac = hmac($bits);
    my $size = $bits / 8;
    die "HKDF requires at least $size bytes of key material" if length($prk) < $size;
    die "Invalid HKDF output length"
        unless defined($length) && !ref($length) && $length =~ /\A[0-9]+\z/ && $length <= 255 * $size;

    my ($out, $block) = ('', '');
    for (my $i = 1; length($out) < $length; ++$i) {
        $block = $hmac->($block, $info, chr($i), $prk);
        $out .= $block;
    }
    return substr($out, 0, $length);
}

sub check_bytes (@values) {
    for (@values) {
        die "HKDF requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
}

1;
