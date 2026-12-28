use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::X25519;

# Fifteen little-endian limbs in radix 2^17. A product coefficient
# including reduction is below 15 * 19 * (3 * 2^17)^2 < 2^46, so even
# a Perl with 32-bit integers can represent it exactly in a double.
use constant BASE => 1 << 17;

my sub small ($n) { return [$n, (0) x 14] }

my sub decode_u ($bytes) {
    # Ignore the high bit. Non-canonical inputs are reduced by multiply.
    my $u = small(0);
    for my $i (0 .. 254) {
        $u->[int($i / 17)] |= vec($bytes, $i, 1) << ($i % 17);
    }
    return $u;
}

my sub cswap ($swap, $x, $y) {
    my $mask = -$swap;
    for my $i (0 .. 14) {
        my $diff = ($x->[$i] ^ $y->[$i]) & $mask;
        $x->[$i] ^= $diff;
        $y->[$i] ^= $diff;
    }
}

my sub add ($x, $y) {
    return [map { $x->[$_] + $y->[$_] } 0 .. 14];
}

my sub subtract ($x, $y) {
    # Add 2p to keep all limbs nonnegative.
    my @z = map { $x->[$_] + 2 * (BASE - 1) - $y->[$_] } 0 .. 14;
    $z[0] -= 36;
    return \@z;
}

my sub carry ($x) {
    my $carry = 0;
    for my $limb ($x->@*) {
        $limb += $carry;
        $carry = int($limb / BASE);
        $limb -= $carry * BASE;
    }
    return $carry;
}

my sub multiply ($x, $y) {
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

my sub square ($x) { return multiply($x, $x) }

my sub invert ($x) {
    # p - 2 = 2^255 - 21, with all bits set except 2 and 4.
    my $r = small(1);
    for (my $i = 254; $i >= 0; --$i) {
        $r = square($r);
        $r = multiply($r, $x) unless $i == 2 || $i == 4;
    }
    return $r;
}

my sub encode_u ($u) {
    # Adding 19 overflows 255 bits exactly when u >= p. In that case
    # the low 255 bits are u - p.
    my $reduced = [$u->@*];
    $reduced->[0] += 19;
    my $overflow = carry($reduced);
    cswap($overflow, $u, $reduced);

    my $bytes = "\0" x 32;
    for my $i (0 .. 254) {
        vec($bytes, $i, 1) = ($u->[int($i / 17)] >> ($i % 17)) & 1;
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
    my $a24 = small(121665);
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
        $z2 = multiply($e, add($aa, multiply($a24, $e)));
    }
    cswap($swap, $x2, $x3);
    cswap($swap, $z2, $z3);

    my $secret = encode_u(multiply($x2, invert($z2)));
    die "All-zero X25519 shared secret" unless unpack('%32C*', $secret);
    return $secret;
}

1;
