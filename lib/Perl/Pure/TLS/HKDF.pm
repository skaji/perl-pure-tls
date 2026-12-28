use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::HKDF;

use Digest::SHA qw(hmac_sha256);

# RFC 5869 with SHA-256. Digest::SHA takes the HMAC key last.
sub extract ($salt, $ikm) {
    check_bytes($salt, $ikm);
    return hmac_sha256($ikm, $salt);
}

sub expand ($prk, $info, $length) {
    check_bytes($prk, $info);
    die "HKDF requires at least 32 bytes of key material" if length($prk) < 32;
    die "Invalid HKDF output length"
        unless defined($length) && !ref($length) && $length =~ /\A[0-9]+\z/ && $length <= 255 * 32;

    my ($out, $block) = ('', '');
    for (my $i = 1; length($out) < $length; ++$i) {
        $block = hmac_sha256($block, $info, chr($i), $prk);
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
