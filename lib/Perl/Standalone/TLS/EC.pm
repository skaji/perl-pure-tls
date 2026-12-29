use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::EC;

use Digest::SHA qw(sha256 sha384);
use POSIX qw(floor);
use Perl::Standalone::TLS::DER;
use Perl::Standalone::TLS::Random ();

# Field elements have little-endian 16-bit limbs. Points use homogeneous
# coordinates (X:Y:Z) with affine coordinates (X/Z, Y/Z).
my sub limbs ($bytes) { return [reverse unpack 'n*', $bytes] }

my sub parameters ($p, $n, $b, $x, $y) {
    my $size = length $p;
    my $zero = [(0) x ($size / 2)];
    my $one  = [1, (0) x ($size / 2 - 1)];
    return {
        size => $size, p => $p, n => $n, b => limbs($b),
        generator => [limbs($x), limbs($y), $one],
        infinity => [$zero, $one, $zero],
        one => $one,
    };
}

# NIST SP 800-186 sections 3.2.1.3 and 3.2.1.4.
my %curve = (
    p256 => parameters(map { pack 'H*', $_ } qw(
        ffffffff00000001000000000000000000000000ffffffffffffffffffffffff
        ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
        6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
        4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
    )),
    p384 => parameters(map { pack 'H*', $_ } qw(
        fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff
        ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
        b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
        aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7
        3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f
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
    # Defer carries through addition and subtraction. The point formulas
    # bound each input limb by 12 * 2^16. Even after the folds below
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

# Complete addition for a = -3 (Renes, Costello and Batina, Appendix A.2,
# https://eprint.iacr.org/2015/1060). This also handles doubling,
# opposite points and the point at infinity.
my sub point_add ($c, $p, $q) {
    my ($x, $y, $z) = $p->@*;
    my ($u, $v, $w) = $q->@*;
    my $xx = mul($x, $u);
    my $yy = mul($y, $v);
    my $zz = mul($z, $w);
    my $xy = subtract(mul(add($x, $y), add($u, $v)), add($xx, $yy));
    my $yz = subtract(mul(add($y, $z), add($v, $w)), add($yy, $zz));
    my $xz = subtract(mul(add($x, $z), add($u, $w)), add($xx, $zz));

    my $d = triple(subtract($xz, mul($c->{b}, $zz)));
    my $plus  = add($yy, $d);
    my $minus = subtract($yy, $d);
    my $e = triple(subtract(mul($c->{b}, $xz), add($xx, triple($zz))));
    my $f = triple(subtract($xx, $zz));
    return [
        subtract(mul($xy, $plus), mul($yz, $e)),
        add(mul($plus, $minus), mul($e, $f)),
        add(mul($yz, $minus), mul($xy, $f)),
    ];
}

my sub affine ($c, $point) {
    my ($x, $y, $z) = $point->@*;
    die "Invalid EC point at infinity\n" unless unpack('%32C*', encode($z));
    # Invert using the fixed public exponent p - 2. Both primes end in ff.
    my $exponent = substr($c->{p}, 0, -1) . "\xfd";
    my $inv = $c->{one};
    for my $bit (split //, unpack('B*', $exponent)) {
        $inv = mul($inv, $inv);
        $inv = mul($inv, $z) if $bit;
    }
    return (encode(mul($x, $inv)), encode(mul($y, $inv)));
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
    return bless { curve => $curve, point => [$x, $y, [$c->{one}->@*]] }, __PACKAGE__;
}

# P-256 ECDHE. Always evaluate both candidates for every scalar bit.
# Perl operations themselves have no constant-time guarantee.
my sub scale ($point, $secret) {
    my $c = $curve{p256};
    my $r = $c->{infinity};
    for my $i (0 .. 255) {
        my $bit = vec($secret, $i ^ 7, 1);
        my $double = point_add($c, $r, $r);
        my $sum = point_add($c, $double, $point);
        $r = [map { select_limbs($double->[$_], $sum->[$_], $bit) } 0 .. 2];
    }
    return affine($c, $r);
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
        my ($x, $y) = scale($curve{p256}{generator}, $secret);
        return ($secret, "\x04$x$y");
    }
    die "Cannot generate a valid P-256 scalar\n";
}

sub shared_secret ($secret, $peer) {
    die "Invalid P-256 scalar\n" unless valid_secret($secret);
    my $key = public_key('p256', $peer);
    my ($x) = scale($key->{point}, $secret);
    return $x;
}

# ECDSA only operates on public data here. Use core Math::BigInt for
# the two scalar coefficients modulo n, independently of the field p.
my sub integer ($bytes) {
    return Math::BigInt->from_hex('0x' . unpack('H*', $bytes));
}

my sub scalar_bytes ($v, $length) {
    my $hex = substr($v->as_hex, 2);
    return pack 'H*', ('0' x (2 * $length - length($hex))) . $hex;
}

my sub signature_integer ($der, $size, $order) {
    my $n = integer($der->unsigned($size + 1));
    die "ECDSA signature integer out of range\n" if $n->is_zero || $n->bcmp($order) >= 0;
    return $n;
}

sub verify ($key, $hash, $message, $signature) {
    die "Expected an EC public key\n" unless ref($key) eq __PACKAGE__;
    check_bytes($hash, $message, $signature);
    # Honor the exact integer operations even if the caller sets global
    # rounding for Math::BigInt elsewhere in the application.
    require Math::BigInt;
    no warnings "once";
    local $Math::BigInt::accuracy;
    local $Math::BigInt::precision;
    my $c = $curve{$key->{curve}};
    my $size = $c->{size};
    my $order = integer($c->{n});
    die "Oversized ECDSA signature\n" if length($signature) > 8 + 2 * $size;
    my $der = Perl::Standalone::TLS::DER->new($signature);
    my $seq = $der->sequence;
    $der->end;
    my $r = signature_integer($seq, $size, $order);
    my $s = signature_integer($seq, $size, $order);
    $seq->end;

    # FIPS 186-5 section 6.4.2. Keep the leftmost order bits of a
    # longer hash, and use the entire hash when it is shorter.
    my $digest = $hash eq 'sha256' ? sha256($message)
               : $hash eq 'sha384' ? sha384($message)
               : die "Unsupported ECDSA hash\n";
    my $z = integer(substr($digest, 0, $size));
    my $w = $s->bmodinv($order);
    die "Invalid ECDSA inverse\n" if $w->is_nan;
    my $u = scalar_bytes($z->bmul($w)->bmod($order), $size);
    my $v = scalar_bytes($r->copy->bmul($w)->bmod($order), $size);

    # Simultaneously multiply the generator by u and the public key by v.
    my $g = $c->{generator};
    my $q = $key->{point};
    my @points = ($c->{infinity}, $g, $q, point_add($c, $g, $q));
    my $sum = $c->{infinity};
    for my $i (0 .. 8 * $size - 1) {
        $sum = point_add($c, $sum, $sum);
        my $index = vec($u, $i ^ 7, 1) + 2 * vec($v, $i ^ 7, 1);
        $sum = point_add($c, $sum, $points[$index]) if $index;
    }
    my ($x) = affine($c, $sum);
    my $cmp = integer($x)->bmod($order)->bcmp($r);
    die "Invalid ECDSA signature\n" unless defined($cmp) && $cmp == 0;
    return 1;
}

1;
