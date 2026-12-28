use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::RSA;

use experimental qw(bitwise);
use Digest::SHA qw(sha256 sha384 sha512);
use Math::BigInt;
use Perl::Pure::TLS::DER;

# Parse the RSAPublicKey inside the subjectPublicKey BIT STRING. Store n
# as unsigned big-endian octets so signatures can be range-checked before
# any bignum arithmetic.
sub public_key ($bytes) {
    my $encoded = Perl::Pure::TLS::DER->new($bytes);
    my $rsa = $encoded->sequence;
    $encoded->end;
    my $n = $rsa->unsigned;
    my $e = $rsa->number;
    $rsa->end;
    die "Unsupported RSA modulus\n"
        unless length($n) >= 256 && length($n) <= 512 && (ord(substr($n, -1)) & 1);
    my $bits = 8 * (length($n) - 1);
    my $top = ord $n;
    while ($top) {
        ++$bits;
        $top >>= 1;
    }
    die "RSA modulus is shorter than 2048 bits\n" if $bits < 2048;
    die "Invalid RSA exponent\n" unless $e >= 3 && $e <= 0x7fffffff && ($e & 1);
    return { n => $n, e => $e, bits => $bits };
}

# RSAVP1 and I2OSP (RFC 8017). PSS may require one fewer byte than n.
my sub recover ($key, $signature, $length) {
    die "Invalid RSA signature length or value\n"
        unless defined($signature) && !ref($signature) && utf8::downgrade($signature, 1)
            && length($signature) == length($key->{n}) && $signature lt $key->{n};
    # Public-key operations require exact integers even if the application
    # has set process-wide rounding options.
    local ($Math::BigInt::accuracy, $Math::BigInt::precision);
    my $s = Math::BigInt->from_hex('0x' . unpack('H*', $signature));
    my $n = Math::BigInt->from_hex('0x' . unpack('H*', $key->{n}));
    my $hex = substr($s->bmodpow($key->{e}, $n)->as_hex, 2);
    die "Oversized RSA encoded message\n" if length($hex) > 2 * $length;
    return pack 'H*', ('0' x (2 * $length - length $hex)) . $hex;
}

# Compare the entire encoded message, including the DER DigestInfo prefix,
# padding and separator. Never parse an attacker-selected DigestInfo.
sub verify_pkcs1 ($key, $hash, $message, $signature) {
    my $info;
    if ($hash eq 'sha256') {
        $info = pack('H*', '3031300d060960864801650304020105000420') . sha256($message);
    } elsif ($hash eq 'sha384') {
        $info = pack('H*', '3041300d060960864801650304020205000430') . sha384($message);
    } elsif ($hash eq 'sha512') {
        $info = pack('H*', '3051300d060960864801650304020305000440') . sha512($message);
    } else {
        die "Unsupported RSA signature hash\n";
    }
    my $k = length $key->{n};
    my $padding = "\xff" x ($k - length($info) - 3);
    die "Invalid RSA certificate signature\n"
        unless recover($key, $signature, $k) eq "\x00\x01$padding\x00$info";
    return 1;
}

# RFC 9846 section 4.3.3 requires MGF1 with the same hash as the
# signature, and exactly one hash output's worth of salt.
my %digests = (sha256 => \&sha256, sha384 => \&sha384, sha512 => \&sha512);

sub verify_pss ($key, $hash, $message, $signature) {
    my $digest = $digests{$hash} // die "Unsupported RSA-PSS hash\n";
    my $m_hash = $digest->($message);
    my $h_len = length $m_hash;
    my $bits = $key->{bits} - 1;
    my $length = int(($bits + 7) / 8);
    my $em = recover($key, $signature, $length);
    my $db_length = $length - $h_len - 1;
    my $masked = substr($em, 0, $db_length);
    my $h = substr($em, $db_length, $h_len);
    my $mask = 255 >> (8 * $length - $bits);
    die "Invalid RSA-PSS encoding\n"
        if substr($em, -1) ne "\xbc" || (ord($masked) & ~$mask);

    my $mgf = '';
    for (my $i = 0; length($mgf) < $db_length; ++$i) {
        $mgf .= $digest->($h . pack('N', $i));
    }
    my $db = $masked ^. substr($mgf, 0, $db_length);
    substr($db, 0, 1) = chr(ord($db) & $mask);
    die "Invalid RSA-PSS signature\n"
        unless substr($db, 0, -$h_len) eq ("\0" x ($db_length - $h_len - 1)) . "\x01"
            && $h eq $digest->(("\0" x 8) . $m_hash . substr($db, -$h_len));
    return 1;
}

1;
