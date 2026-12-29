use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::KeySchedule;

use Digest::SHA qw(sha256 sha384 hmac_sha256 hmac_sha384);
use Exporter 'import';
use Perl::Standalone::TLS::HKDF ();

our @EXPORT_OK = qw(expand_label handshake_secret master_secret finished);

# RFC 9846 section 7.1. Every TLS secret has the negotiated hash length.
# The ECDHE input, AEAD key and IV have independent lengths.
sub expand_label ($secret, $label, $context = '', $length = length $secret) {
    die "Invalid TLS label" unless length($label) && length($label) <= 249;
    die "Invalid TLS context" if length($context) > 255;
    my $info = pack('n C/a* C/a*', $length, "tls13 $label", $context);
    return Perl::Standalone::TLS::HKDF::expand($secret, $info, $length, 8 * length $secret);
}

my sub derive ($secret, $input) {
    my $bits = 8 * length $secret;
    my $salt = expand_label($secret, 'derived', $bits == 384 ? sha384('') : sha256(''));
    return Perl::Standalone::TLS::HKDF::extract($salt, $input, $bits);
}

sub handshake_secret ($shared, $bits = 256) {
    die "Unsupported TLS hash" unless $bits == 256 || $bits == 384;
    my $zero = "\0" x ($bits / 8);
    my $early = Perl::Standalone::TLS::HKDF::extract($zero, $zero, $bits);
    return derive($early, $shared);
}

sub master_secret ($handshake) {
    return derive($handshake, "\0" x length $handshake);
}

sub finished ($traffic, $hash) {
    die "Invalid transcript hash length" if length($hash) != length($traffic);
    my $key = expand_label($traffic, 'finished');
    return length($key) == 48 ? hmac_sha384($hash, $key) : hmac_sha256($hash, $key);
}

1;
