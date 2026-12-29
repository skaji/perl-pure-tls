use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::EC;

use Digest::SHA qw(sha256 sha384);
use POSIX qw(floor);
use Perl::Standalone::TLS::DER;
use Perl::Standalone::TLS::Native ();
use Perl::Standalone::TLS::Random ();

# Field elements for public key validation use little-endian 16-bit limbs.
my sub limbs ($bytes) { return [reverse unpack 'n*', $bytes] }

my sub parameters ($p, $n, $b) {
    return { size => length($p), p => $p, n => $n, b => limbs($b) };
}

# NIST SP 800-186 sections 3.2.1.3 and 3.2.1.4.
my %curve = (
    p256 => parameters(map { pack 'H*', $_ } qw(
        ffffffff00000001000000000000000000000000ffffffffffffffffffffffff
        ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
    )),
    p384 => parameters(map { pack 'H*', $_ } qw(
        fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff
        ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
        b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
    )),
);

my sub add ($x, $y) { return [map { $x->[$_] + $y->[$_] } 0 .. $x->$#*] }
my sub subtract ($x, $y) { return [map { $x->[$_] - $y->[$_] } 0 .. $x->$#*] }
my sub triple ($x) { return [map { 3 * $_ } $x->@*] }

# Fold a coefficient of 2^256 or 2^384, shifted by i limbs, using
# 2^256 = 1 - 2^96 - 2^192 + 2^224 (mod p256) and
# 2^384 = 1 - 2^32 + 2^96 + 2^128 (mod p384).
my sub fold ($x, $n, $i, $v) {
    $x->[$i] += $v;
    if ($n == 16) {
        $x->[$i + 6]  -= $v;
        $x->[$i + 12] -= $v;
        $x->[$i + 14] += $v;
    } else {
        $x->[$i + 2] -= $v;
        $x->[$i + 6] += $v;
        $x->[$i + 8] += $v;
    }
}

# Coefficients fit signed 64-bit integers. The fast carry also
# requires arithmetic right shift to round negative values down.
use constant WIDE => ~0 > 0xffffffff;
use constant SIGNED_SHIFT => do { use integer; (-1 >> 16) == -1 };

my sub carry ($x) {
    my $c = 0;
    if (WIDE && SIGNED_SHIFT) {
        use integer;
        for my $v ($x->@*) {
            $v += $c;
            $c = $v >> 16;
            $v &= 65535;
        }
        return $c;
    }
    for my $v ($x->@*) {
        $v += $c;
        $c = floor($v / 65536);
        $v -= $c * 65536;
    }
    return $c;
}

my sub normalize ($x) {
    # The first carry has magnitude below 2^32. Folding it leaves at
    # most a single carry or borrow. Propagate that one unconditionally.
    for (1 .. 2) {
        my $c = carry($x);
        fold($x, scalar($x->@*), 0, $c);
    }
    carry($x);
    return $x;
}

my sub mul ($x, $y) {
    # Inputs here are normalized 16-bit limbs. Even after the folds below
    # each coefficient contains at most 395 products, fitting in 48 bits.
    # To bound the count, start with 1, 2, ..., n, ..., 2, 1 products
    # and apply each fold below with all positive signs.
    my $n = $x->@*;
    my @z = (0) x (2 * $n - 1);
    use if WIDE, 'integer';
    my $row = 0;
    for my $v ($x->@*) {
        my $j = $row++;
        $z[$j++] += $v * $_ for $y->@*;
    }
    for (my $i = $n - 2; $i >= 0; --$i) {
        fold(\@z, $n, $i, $z[$n + $i]);
    }
    $#z = $n - 1;
    return normalize(\@z);
}

my sub select_limbs ($x, $y, $bit) {
    return [map { $x->[$_] + $bit * ($y->[$_] - $x->[$_]) } 0 .. $x->$#*];
}

my sub encode ($x) {
    # Subtract p if the normalized value is >= p.
    my $a = normalize([$x->@*]);
    my $b = [$a->@*];
    fold($b, scalar($b->@*), 0, 1);
    my $overflow = carry($b);
    my $reduced = select_limbs($a, $b, $overflow);
    return pack 'n*', reverse $reduced->@*;
}

my sub check_bytes (@inputs) {
    for (@inputs) {
        die "EC requires byte strings\n" if !defined || ref || utf8::is_utf8($_);
    }
}

sub public_key ($curve, $encoded) {
    check_bytes($curve, $encoded);
    my $c = $curve{$curve} or die "Unsupported EC curve\n";
    my $size = $c->{size};
    die "Expected an uncompressed EC public key\n"
        unless length($encoded) == 1 + 2 * $size && ord($encoded) == 4;
    my $u = substr($encoded, 1, $size);
    my $v = substr($encoded, 1 + $size);
    die "EC coordinate out of range\n" unless $u lt $c->{p} && $v lt $c->{p};

    # Both curves have cofactor one. Every finite point satisfying
    # y^2 = x^3 - 3x + b belongs to the prime-order group.
    my ($x, $y) = (limbs($u), limbs($v));
    my $rhs = add(subtract(mul(mul($x, $x), $x), triple($x)), $c->{b});
    die "EC public key is not on the curve\n" unless encode(mul($y, $y)) eq encode($rhs);
    return bless { curve => $curve, encoded => $encoded }, __PACKAGE__;
}

my sub valid_secret ($secret) {
    check_bytes($secret);
    die "Expected a 32-byte P-256 scalar\n" unless length($secret) == 32;
    my $diff = subtract(limbs($secret), limbs($curve{p256}{n}));
    my $borrow = carry($diff);
    return unpack('%32C*', $secret) && $borrow;
}

sub generate () {
    # Rejection sampling gives a uniform integer in [1, n-1].
    for (1 .. 64) {
        my $secret = Perl::Standalone::TLS::Random::bytes(32);
        next unless valid_secret($secret);
        return ($secret, Perl::Standalone::TLS::Native->instance->p256_public($secret));
    }
    die "Cannot generate a valid P-256 scalar\n";
}

sub shared_secret ($secret, $peer) {
    die "Invalid P-256 scalar\n" unless valid_secret($secret);
    my $key = public_key('p256', $peer);
    return Perl::Standalone::TLS::Native->instance->p256($secret, $key->{encoded});
}

# Convert canonical positive DER integers to fixed-width unsigned bytes.
my sub signature_integer ($der, $size, $order) {
    my $n = $der->unsigned($size + 1);
    die "ECDSA signature integer out of range\n"
        if $n eq "\0" || length($n) > $size || (length($n) == $size && $n ge $order);
    return ("\0" x ($size - length($n))) . $n;
}

sub verify ($key, $hash, $message, $signature) {
    die "Expected an EC public key\n" unless ref($key) eq __PACKAGE__;
    check_bytes($hash, $message, $signature);
    my $c = $curve{$key->{curve}};
    my $size = $c->{size};
    my $order = $c->{n};
    die "Oversized ECDSA signature\n" if length($signature) > 8 + 2 * $size;
    my $der = Perl::Standalone::TLS::DER->new($signature);
    my $seq = $der->sequence;
    $der->end;
    my $r = signature_integer($seq, $size, $order);
    my $s = signature_integer($seq, $size, $order);
    $seq->end;

    my $digest = $hash eq 'sha256' ? sha256($message)
               : $hash eq 'sha384' ? sha384($message)
               : die "Unsupported ECDSA hash\n";
    return Perl::Standalone::TLS::Native->instance->ecdsa_verify(
        $key->{encoded}, $r . $s, $digest,
    );
}

1;
