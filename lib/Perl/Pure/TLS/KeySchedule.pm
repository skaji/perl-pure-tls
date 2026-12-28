use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::KeySchedule;

use Digest::SHA qw(sha256 hmac_sha256);
use Exporter 'import';
use Perl::Pure::TLS::HKDF ();

our @EXPORT_OK = qw(expand_label handshake_secret master_secret finished);

# RFC 8446 section 7.1. The context for Derive-Secret is a hash, even
# for an empty transcript. For key, iv and finished it is zero bytes.
sub expand_label ($secret, $label, $context = '', $length = 32) {
    die "Invalid TLS label" unless length($label) && length($label) <= 249;
    die "Invalid TLS context" if length($context) > 255;
    my $info = pack('n C/a* C/a*', $length, "tls13 $label", $context);
    return Perl::Pure::TLS::HKDF::expand($secret, $info, $length);
}

my $zero = "\0" x 32;

my sub derive ($secret, $input) {
    my $salt = expand_label($secret, 'derived', sha256(''));
    return Perl::Pure::TLS::HKDF::extract($salt, $input);
}

sub handshake_secret ($shared) {
    my $early = Perl::Pure::TLS::HKDF::extract($zero, $zero);
    return derive($early, $shared);
}

sub master_secret ($handshake) {
    return derive($handshake, $zero);
}

sub finished ($traffic, $hash) {
    return hmac_sha256($hash, expand_label($traffic, 'finished'));
}

1;
