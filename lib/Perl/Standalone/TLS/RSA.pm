use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::RSA;

use experimental qw(bitwise);
use Digest::SHA qw(sha256 sha384 sha512);
use Perl::Standalone::TLS::DER;

# Parse the RSAPublicKey inside the subjectPublicKey BIT STRING. Store n
# as unsigned big-endian octets so signatures can be range-checked before
# any bignum arithmetic.
sub public_key ($bytes) {
    my $encoded = Perl::Standalone::TLS::DER->new($bytes);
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

# Public signature verification with exponent 65537 on 64-bit Perl.
# Use Montgomery products with R = 2^(27*k). At the 4096-bit limit
# k is at most 152. Each column has at most 2*k products of two
# 27-bit limbs plus carry, which fits in a signed 64-bit integer.
use constant MASK => (1 << 27) - 1;

my sub limbs ($bytes, $k) {
    # A leading partial byte can straddle a limb boundary. Keep exactly k limbs.
    my $bits = unpack 'b*', scalar reverse $bytes;
    $bits = substr($bits . ('0' x 27), 0, 27 * $k);
    return [map { unpack 'V', pack 'b32', $_ } unpack '(a27)*', $bits];
}

my sub montgomery ($x, $y, $n, $neg) {
    use integer;
    my @n = $n->@*;
    my $k = @n;
    my @x = $x->@*;
    my @z = (0) x (2 * $k);
    if ($x == $y) {
        for my $i (0 .. $k - 1) {
            my $a = $x[$i];
            $z[2 * $i] += $a * $a;
            $a *= 2;
            $z[$i + $_] += $a * $x[$_] for $i + 1 .. $k - 1;
        }
    } else {
        for my $i (0 .. $k - 1) {
            my $a = $x[$i];
            my $j = $i;
            $z[$j++] += $a * $_ for $y->@*;
        }
    }
    # Cancel each low limb by adding a multiple of n. The low half
    # then vanishes, leaving x*y/R mod n in the upper half.
    for my $i (0 .. $k - 1) {
        my $q = (($z[$i] & MASK) * $neg) & MASK;
        my $j = $i;
        $z[$j++] += $q * $_ for @n;
        $z[$i + 1] += $z[$i] >> 27;
    }
    my @r;
    my $carry = 0;
    for my $i ($k .. 2 * $k - 1) {
        $carry += $z[$i];
        push @r, $carry & MASK;
        $carry >>= 27;
    }
    # Since x and y are below n, the result is below 2*n.
    if (!$carry) {
        for (my $i = $k - 1; $i >= 0; --$i) {
            return \@r if $r[$i] < $n[$i];
            last if $r[$i] > $n[$i];
        }
    }
    my $borrow = 0;
    for my $i (0 .. $k - 1) {
        my $v = $r[$i] - $n[$i] - $borrow;
        $r[$i] = $v & MASK;
        $borrow = $v < 0;
    }
    return \@r;
}

# Compute s*R mod n using normalized multiword division (Knuth, TAOCP 4.3.1).
my sub scale ($s, $modulus) {
    use integer;
    my @n = $modulus->@*;
    my $k = @n;
    my @z = ((0) x $k, $s->@*, 0);
    die "Invalid RSA modulus\n" unless $n[-1];
    my $shift = 0;
    ++$shift while ($n[-1] << $shift) < (1 << 26);
    for my $words (\@n, \@z) {
        my $carry = 0;
        for ($words->@*) {
            my $v = ($_ << $shift) + $carry;
            $_ = $v & MASK;
            $carry = $v >> 27;
        }
    }
    for (my $i = $k - 1; $i >= 0; --$i) {
        my $hi = $i + $k;
        my $q = (($z[$hi] << 27) + $z[$hi - 1]) / $n[-1];
        my $borrow = 0;
        my $j = $i;
        for (@n) {
            # Subtract using nonnegative intermediates for the right shift.
            my $v = $q * $_ + $borrow + MASK - $z[$j];
            $z[$j++] = MASK - ($v & MASK);
            $borrow = $v >> 27;
        }
        $z[$hi] -= $borrow;
        # The two leading limbs give an upper estimate. Add n back
        # if the estimated quotient exceeded the true quotient.
        while ($z[$hi] < 0) {
            my $carry = 0;
            $j = $i;
            for (@n) {
                my $v = $z[$j] + $_ + $carry;
                $z[$j++] = $v & MASK;
                $carry = $v >> 27;
            }
            $z[$hi] += $carry;
        }
    }
    # Undo the normalization on the remainder.
    return [map {
        (($z[$_] >> $shift) | ($z[$_ + 1] << (27 - $shift))) & MASK
    } 0 .. $k - 1];
}

my sub recover_65537 ($key, $signature, $length) {
    use integer;
    my $k = ($key->{bits} + 26) / 27;
    my $n = limbs($key->{n}, $k);
    my $s = limbs($signature, $k);
    # Newton iteration doubles the number of correct inverse bits.
    my $u = 1;
    $u = ($u * (2 - (($u * $n->[0]) & MASK))) & MASK for 1 .. 5;
    my $neg = (-$u) & MASK;

    # After 16 squarings in Montgomery form the value is s^65536 * R
    # modulo n. Multiply by the original s to remove R and finish RSAVP1.
    my $x = scale($s, $n);
    $x = montgomery($x, $x, $n, $neg) for 1 .. 16;
    $x = montgomery($x, $s, $n, $neg);
    my $bits = join '', map { unpack 'b27', pack 'V', $_ } $x->@*;
    my $bytes = pack 'b*', $bits;
    die "Oversized RSA encoded message\n" if substr($bytes, $length) =~ /[^\0]/;
    return scalar reverse substr($bytes, 0, $length);
}

# RSAVP1 and I2OSP (RFC 8017). PSS may require one fewer byte than n.
my sub recover ($key, $signature, $length) {
    die "Invalid RSA signature length or value\n"
        unless defined($signature) && !ref($signature) && utf8::downgrade($signature, 1)
            && length($signature) == length($key->{n}) && $signature lt $key->{n};
    return recover_65537($key, $signature, $length) if ~0 > 0xffffffff && $key->{e} == 65537;
    # Public-key operations require exact integers even if the application
    # has set process-wide rounding options.
    require Math::BigInt;
    no warnings "once";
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
