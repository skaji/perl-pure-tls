use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::X25519;

# Little-endian limbs. Use ref10's alternating 26/25-bit layout on
# 64-bit Perl and radix 2^17 on Perl with smaller integers.
use constant WIDE => ~0 > 0xffffffff;
use constant LAST => WIDE ? 9 : 14;
use constant BASE => 1 << 17;

my @width = WIDE ? ((26, 25) x 5) : ((17) x 15);

# Add 2p before subtraction to keep all limbs nonnegative.
my @twice_p = map { 2 * ((1 << $_) - 1) } @width;
$twice_p[0] -= 36;

my sub small ($n) { return [$n, (0) x LAST] }

my sub decode_u ($bytes) {
    # Ignore the high bit. Non-canonical inputs are reduced by multiply.
    my $u = small(0);
    my $pos = 0;
    for my $j (0 .. LAST) {
        $u->[$j] |= vec($bytes, $pos++, 1) << $_ for 0 .. $width[$j] - 1;
    }
    return $u;
}

my sub cswap ($swap, $x, $y) {
    use integer;
    my $mask = -$swap;
    for my $i (0 .. LAST) {
        my $diff = ($x->[$i] ^ $y->[$i]) & $mask;
        $x->[$i] ^= $diff;
        $y->[$i] ^= $diff;
    }
}

my sub add ($x, $y) {
    use integer;
    return [
        $x->[0] + $y->[0], $x->[1] + $y->[1],
        $x->[2] + $y->[2], $x->[3] + $y->[3],
        $x->[4] + $y->[4], $x->[5] + $y->[5],
        $x->[6] + $y->[6], $x->[7] + $y->[7],
        $x->[8] + $y->[8], $x->[9] + $y->[9],
    ] if WIDE;
    return [map { $x->[$_] + $y->[$_] } 0 .. LAST];
}

my sub subtract ($x, $y) {
    use integer;
    return [
        $x->[0] + $twice_p[0] - $y->[0], $x->[1] + $twice_p[1] - $y->[1],
        $x->[2] + $twice_p[2] - $y->[2], $x->[3] + $twice_p[3] - $y->[3],
        $x->[4] + $twice_p[4] - $y->[4], $x->[5] + $twice_p[5] - $y->[5],
        $x->[6] + $twice_p[6] - $y->[6], $x->[7] + $twice_p[7] - $y->[7],
        $x->[8] + $twice_p[8] - $y->[8], $x->[9] + $twice_p[9] - $y->[9],
    ] if WIDE;
    return [map { $x->[$_] + $twice_p[$_] - $y->[$_] } 0 .. LAST];
}

# On 32-bit Perl each product coefficient is smaller than
# 15 * 19 * (3 * 2^17)^2 < 2^46 and fits exactly in a double.
my sub carry ($x) {
    my $carry = 0;
    for my $limb ($x->@*) {
        $limb += $carry;
        $carry = int($limb / BASE);
        $limb -= $carry * BASE;
    }
    return $carry;
}

my sub multiply32 ($x, $y) {
    my @z = (0) x 29;
    for my $i (0 .. 14) {
        my $v = $x->[$i];
        $z[$i + $_] += $v * $y->[$_] for 0 .. 14;
    }
    # BASE^15 = 2^255 = 19 (mod p).
    $z[$_ - 15] += 19 * $z[$_] for 15 .. 28;
    $#z = 14;
    # Fold the first carry, then propagate any single-bit overflow.
    for (1 .. 3) {
        my $overflow = carry(\@z);
        $z[0] += 19 * $overflow;
    }
    return \@z;
}

# Limb i starts at ceil(25.5 * i). Products of odd-indexed limbs
# gain a factor of 2, and terms wrapping past bit 254 gain a factor
# of 19 since 2^255 = 19 mod p. Squaring combines symmetric terms.
#
# Inputs are normalized limbs, sums or differences, all below
# 3 times the limb radix. Even with the extra factor of 2, two
# 25-bit limbs contribute less than two 26-bit limbs would. Thus
# each coefficient is below 10 * 19 * (3 * 2^26)^2. Adding a carry
# below 2^38 still fits in a signed 64-bit integer.
my sub reduce64 ($z0, $z1, $z2, $z3, $z4, $z5, $z6, $z7, $z8, $z9) {
    use integer;

    # After folding the first carry, the next carry into limb 1 is
    # below 2^17. If that overflows all the way through limb 9, limb 1
    # is now below 2^17 and can absorb the last carry from limb 0.
    for (1 .. 2) {
        $z1 += ($z0 >> 26); $z0 &= 0x3ffffff;
        $z2 += ($z1 >> 25); $z1 &= 0x1ffffff;
        $z3 += ($z2 >> 26); $z2 &= 0x3ffffff;
        $z4 += ($z3 >> 25); $z3 &= 0x1ffffff;
        $z5 += ($z4 >> 26); $z4 &= 0x3ffffff;
        $z6 += ($z5 >> 25); $z5 &= 0x1ffffff;
        $z7 += ($z6 >> 26); $z6 &= 0x3ffffff;
        $z8 += ($z7 >> 25); $z7 &= 0x1ffffff;
        $z9 += ($z8 >> 26); $z8 &= 0x3ffffff;
        $z0 += 19 * ($z9 >> 25); $z9 &= 0x1ffffff;
    }
    $z1 += ($z0 >> 26); $z0 &= 0x3ffffff;
    return [$z0, $z1, $z2, $z3, $z4, $z5, $z6, $z7, $z8, $z9];
}

my sub multiply ($x, $y) {
    return multiply32($x, $y) unless WIDE;

    use integer;
    my ($x0, $x1, $x2, $x3, $x4, $x5, $x6, $x7, $x8, $x9) = $x->@*;
    my ($y0, $y1, $y2, $y3, $y4, $y5, $y6, $y7, $y8, $y9) = $y->@*;
    return reduce64(
        $x0 * $y0 + 19 * ($x2 * $y8 + $x4 * $y6 + $x6 * $y4 + $x8 * $y2)
            + 38 * ($x1 * $y9 + $x3 * $y7 + $x5 * $y5 + $x7 * $y3 + $x9 * $y1),
        $x0 * $y1 + $x1 * $y0
            + 19 * ($x2 * $y9 + $x3 * $y8 + $x4 * $y7 + $x5 * $y6
                + $x6 * $y5 + $x7 * $y4 + $x8 * $y3 + $x9 * $y2),
        $x0 * $y2 + $x2 * $y0 + 2 * ($x1 * $y1) + 19 * ($x4 * $y8 + $x6 * $y6 + $x8 * $y4)
            + 38 * ($x3 * $y9 + $x5 * $y7 + $x7 * $y5 + $x9 * $y3),
        $x0 * $y3 + $x1 * $y2 + $x2 * $y1 + $x3 * $y0
            + 19 * ($x4 * $y9 + $x5 * $y8 + $x6 * $y7 + $x7 * $y6 + $x8 * $y5 + $x9 * $y4),
        $x0 * $y4 + $x2 * $y2 + $x4 * $y0 + 2 * ($x1 * $y3 + $x3 * $y1)
            + 19 * ($x6 * $y8 + $x8 * $y6) + 38 * ($x5 * $y9 + $x7 * $y7 + $x9 * $y5),
        $x0 * $y5 + $x1 * $y4 + $x2 * $y3 + $x3 * $y2 + $x4 * $y1 + $x5 * $y0
            + 19 * ($x6 * $y9 + $x7 * $y8 + $x8 * $y7 + $x9 * $y6),
        $x0 * $y6 + $x2 * $y4 + $x4 * $y2 + $x6 * $y0 + 2 * ($x1 * $y5 + $x3 * $y3 + $x5 * $y1)
            + 19 * ($x8 * $y8) + 38 * ($x7 * $y9 + $x9 * $y7),
        $x0 * $y7 + $x1 * $y6 + $x2 * $y5 + $x3 * $y4
            + $x4 * $y3 + $x5 * $y2 + $x6 * $y1 + $x7 * $y0
            + 19 * ($x8 * $y9 + $x9 * $y8),
        $x0 * $y8 + $x2 * $y6 + $x4 * $y4 + $x6 * $y2 + $x8 * $y0
            + 2 * ($x1 * $y7 + $x3 * $y5 + $x5 * $y3 + $x7 * $y1) + 38 * ($x9 * $y9),
        $x0 * $y9 + $x1 * $y8 + $x2 * $y7 + $x3 * $y6 + $x4 * $y5
            + $x5 * $y4 + $x6 * $y3 + $x7 * $y2 + $x8 * $y1 + $x9 * $y0,
    );
}

my sub square ($x) {
    return multiply($x, $x) unless WIDE;

    use integer;
    my ($x0, $x1, $x2, $x3, $x4, $x5, $x6, $x7, $x8, $x9) = $x->@*;
    return reduce64(
        $x0 * $x0 + 38 * ($x2 * $x8 + $x4 * $x6 + $x5 * $x5) + 76 * ($x1 * $x9 + $x3 * $x7),
        2 * ($x0 * $x1) + 38 * ($x2 * $x9 + $x3 * $x8 + $x4 * $x7 + $x5 * $x6),
        2 * ($x0 * $x2 + $x1 * $x1) + 19 * ($x6 * $x6) + 38 * ($x4 * $x8)
            + 76 * ($x3 * $x9 + $x5 * $x7),
        2 * ($x0 * $x3 + $x1 * $x2) + 38 * ($x4 * $x9 + $x5 * $x8 + $x6 * $x7),
        $x2 * $x2 + 2 * ($x0 * $x4) + 4 * ($x1 * $x3) + 38 * ($x6 * $x8 + $x7 * $x7)
            + 76 * ($x5 * $x9),
        2 * ($x0 * $x5 + $x1 * $x4 + $x2 * $x3) + 38 * ($x6 * $x9 + $x7 * $x8),
        2 * ($x0 * $x6 + $x2 * $x4 + $x3 * $x3) + 4 * ($x1 * $x5) + 19 * ($x8 * $x8)
            + 76 * ($x7 * $x9),
        2 * ($x0 * $x7 + $x1 * $x6 + $x2 * $x5 + $x3 * $x4) + 38 * ($x8 * $x9),
        $x4 * $x4 + 2 * ($x0 * $x8 + $x2 * $x6) + 4 * ($x1 * $x7 + $x3 * $x5)
            + 38 * ($x9 * $x9),
        2 * ($x0 * $x9 + $x1 * $x8 + $x2 * $x7 + $x3 * $x6 + $x4 * $x5),
    );
}

my sub times_a24 ($x) {
    return multiply(small(121665), $x) unless WIDE;

    use integer;
    return reduce64(map { 121665 * $_ } $x->@*);
}

# The fixed ref10 inversion chain computes x^(p - 2). Each tN
# is x^(2^N - 1), ending with (2^250 - 1) * 32 + 11 = 2^255 - 21.
my sub square_n ($x, $count) {
    $x = square($x) for 1 .. $count;
    return $x;
}

my sub invert ($x) {
    my $x2 = square($x);
    my $x9 = multiply(square_n($x2, 2), $x);
    my $x11 = multiply($x9, $x2);
    my $t5 = multiply(square($x11), $x9);
    my $t10 = multiply(square_n($t5, 5), $t5);
    my $t20 = multiply(square_n($t10, 10), $t10);
    my $t40 = multiply(square_n($t20, 20), $t20);
    my $t50 = multiply(square_n($t40, 10), $t10);
    my $t100 = multiply(square_n($t50, 50), $t50);
    my $t200 = multiply(square_n($t100, 100), $t100);
    my $t250 = multiply(square_n($t200, 50), $t50);
    return multiply(square_n($t250, 5), $x11);
}

my sub encode_u ($u) {
    # Adding 19 overflows 255 bits exactly when u >= p. In that case
    # the low 255 bits are u - p.
    my $reduced = [$u->@*];
    $reduced->[0] += 19;
    my $overflow = 0;
    for my $i (0 .. LAST) {
        $reduced->[$i] += $overflow;
        $overflow = $reduced->[$i] >> $width[$i];
        $reduced->[$i] &= (1 << $width[$i]) - 1;
    }
    cswap($overflow, $u, $reduced);

    my $bytes = "\0" x 32;
    my $pos = 0;
    for my $j (0 .. LAST) {
        vec($bytes, $pos++, 1) = ($u->[$j] >> $_) & 1 for 0 .. $width[$j] - 1;
    }
    return $bytes;
}

# RFC 7748, sections 5 and 6.1. The ladder has fixed loop counts and
# masked swaps. Perl itself does not guarantee constant-time arithmetic.

sub public_key ($private) {
    return shared_secret($private, "\x09" . "\0" x 31);
}

sub shared_secret ($private, $peer) {
    for ($private, $peer) {
        die "X25519 requires 32-byte keys"
            unless defined && !ref && !utf8::is_utf8($_) && length == 32;
    }

    vec($private, 0, 8) &= 248;
    vec($private, 31, 8) = (vec($private, 31, 8) & 127) | 64;

    my $x1 = decode_u($peer);
    my ($x2, $z2) = (small(1), small(0));
    my ($x3, $z3) = ([$x1->@*], small(1));
    my $swap = 0;
    for (my $i = 254; $i >= 0; --$i) {
        my $bit = vec($private, $i, 1);
        cswap($swap ^ $bit, $x2, $x3);
        cswap($swap ^ $bit, $z2, $z3);
        $swap = $bit;

        my $a  = add($x2, $z2);
        my $aa = square($a);
        my $b  = subtract($x2, $z2);
        my $bb = square($b);
        my $e  = subtract($aa, $bb);
        my $da = multiply(subtract($x3, $z3), $a);
        my $cb = multiply(add($x3, $z3), $b);
        $x3 = square(add($da, $cb));
        $z3 = multiply($x1, square(subtract($da, $cb)));
        $x2 = multiply($aa, $bb);
        $z2 = multiply($e, add($aa, times_a24($e)));
    }
    cswap($swap, $x2, $x3);
    cswap($swap, $z2, $z3);

    my $secret = encode_u(multiply($x2, invert($z2)));
    die "All-zero X25519 shared secret" unless unpack('%32C*', $secret);
    return $secret;
}

1;
