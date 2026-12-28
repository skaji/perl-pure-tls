use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::AESGCM;

use experimental qw(bitwise);

# FIPS 197, section 5. AES operates on eight parallel bit planes.
# This lets Perl's string operations process every block at once, and
# avoids secret-indexed S-box lookups. Perl makes no timing guarantees.
my sub planes ($bytes) {
    my @bytes = unpack 'C*', $bytes;
    my @p;
    for my $i (0 .. 7) {
        push @p, pack('C*', map { 255 * (($_ >> $i) & 1) } @bytes);
    }
    return \@p;
}

my sub bytes ($planes) {
    my $len = length($planes->[0]);
    my $out = "\0" x $len;
    $out |.= $planes->[$_] &. (chr(1 << $_) x $len) for 0 .. 7;
    return $out;
}

# Field arithmetic for the S-box, modulo x^8 + x^4 + x^3 + x + 1.
my sub reduce ($p) {
    for (my $i = 14; $i >= 8; --$i) {
        $p->[$i - $_] ^.= $p->[$i] for 8, 7, 5, 4;
    }
    return [$p->@[0 .. 7]];
}

my sub multiply ($x, $y) {
    my @p = ("\0" x length($x->[0])) x 15;
    for my $i (0 .. 7) {
        $p[$i + $_] ^.= $x->[$i] &. $y->[$_] for 0 .. 7;
    }
    return reduce(\@p);
}

my sub square ($x) {
    my @p = ("\0" x length($x->[0])) x 15;
    @p[0, 2, 4, 6, 8, 10, 12, 14] = $x->@*;
    return reduce(\@p);
}

my sub sub_bytes ($x) {
    # Compute x^254 (the inverse, mapping zero to zero).
    my $x3 = multiply(square($x), $x);
    my $x7 = multiply(square($x3), $x);
    my $x15 = multiply(square($x7), $x);
    my $x120 = square(square(square($x15)));
    my $inv = square(multiply($x120, $x7));

    # The affine transformation, indexed from the least significant bit.
    my @s;
    for my $i (0 .. 7) {
        $s[$i] = $inv->[$i];
        $s[$i] ^.= $inv->[($i + $_) % 8] for 4 .. 7;
        $s[$i] = ~. $s[$i] if (0x63 >> $i) & 1;
    }
    return \@s;
}

# FIPS 197, section 5.2. Expand four words at a time. AES-256 starts
# with two round keys and uses SubWord alone between RotWord steps.
my sub round_keys ($key) {
    my @keys = unpack '(a16)*', $key;
    my $width = scalar @keys;
    my $rounds = $width == 1 ? 10 : 14;
    my @rcon = (1, 2, 4, 8, 16, 32, 64, 128, 27, 54);
    for my $round ($width .. $rounds) {
        my @words = unpack '(a4)4', $keys[-$width];
        my $last = substr($keys[-1], -4);
        if ($round % $width == 0) {
            $last = substr($last, 1) . substr($last, 0, 1);
            $words[0] ^.= pack('C4', shift(@rcon), 0, 0, 0);
        }
        $words[0] ^.= bytes(sub_bytes(planes($last)));
        $words[$_] ^.= $words[$_ - 1] for 1 .. 3;
        push @keys, join '', @words;
    }
    return @keys;
}

my sub rotate ($s, $n) { return substr($s, $n) . substr($s, 0, $n) }

my sub shift_rows ($s, $n) {
    my $width = 4 * $n;
    for my $plane ($s->@*) {
        my @row = unpack "(a$width)4", $plane;
        $row[$_] = rotate($row[$_], $_ * $n) for 1 .. 3;
        $plane = join '', @row;
    }
}

my sub mix_columns ($s, $n) {
    # Each byte gets XORed with its column sum and twice the XOR of
    # itself and the byte below it (wrapping from row 3 to row 0).
    my @diff = map { $_ ^. rotate($_, 4 * $n) } $s->@*;
    my @twice = @diff[7, 0 .. 6];
    $twice[$_] ^.= $diff[7] for 1, 3, 4;
    for my $i (0 .. 7) {
        $s->[$i] ^.= $twice[$i] ^. $diff[$i] ^. rotate($diff[$i], 8 * $n);
    }
}

my sub check_key ($key) {
    die "AES-GCM requires a 16- or 32-byte key"
        unless defined($key) && !ref($key) && !utf8::is_utf8($key)
            && (length($key) == 16 || length($key) == 32);
}

sub encrypt_blocks ($key, $blocks) {
    check_key($key);
    die "AES-GCM requires complete blocks"
        unless defined($blocks) && !ref($blocks) && !utf8::is_utf8($blocks)
            && length($blocks) && length($blocks) % 16 == 0;
    my $n = length($blocks) / 16;
    # Group matching byte positions from all blocks together in row
    # order so rotations operate on whole rows of the AES state.
    my @order = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15);
    my @indices;
    for my $pos (@order) {
        push @indices, map { 16 * $_ + $pos } 0 .. $n - 1;
    }
    my @keys = round_keys($key);
    my @data = unpack 'C*', $blocks ^. ($keys[0] x $n);
    my $s = planes(pack 'C*', @data[@indices]);
    for my $round (1 .. $#keys) {
        $s = sub_bytes($s);
        shift_rows($s, $n);
        mix_columns($s, $n) unless $round == $#keys;
        my $key_planes = planes($keys[$round]);
        for my $i (0 .. 7) {
            my @bits = split //, $key_planes->[$i];
            $s->[$i] ^.= join '', map { $bits[$_] x $n } @order;
        }
    }
    @data[@indices] = unpack 'C*', bytes($s);
    return pack 'C*', @data;
}

# NIST SP 800-38D, sections 6 and 7. Encrypt the all-zero block, J0
# and all counter blocks together to obtain H, the tag mask and the
# keystream. For 96-bit nonces the initial counter ends in 00000001.
my sub material ($key, $nonce, $length) {
    my $blocks = "\0" x 16;
    $blocks .= $nonce . pack('N', $_) for 1 .. 1 + int(($length + 15) / 16);
    my $bytes = encrypt_blocks($key, $blocks);
    return (substr($bytes, 0, 16), substr($bytes, 16, 16), substr($bytes, 32, $length));
}

my sub ghash ($h, $aad, $ciphertext) {
    # Precompute H times each of the 128 basis elements. In the GCM
    # convention the most significant bit represents the constant term.
    my @basis;
    my ($a, $b, $c, $d) = unpack 'N4', $h;
    for (1 .. 128) {
        push @basis, pack('N4', $a, $b, $c, $d);
        ($a, $b, $c, $d) = (
            ($a >> 1) ^ (0xe1000000 & -($d & 1)),
            ($b >> 1) | (($a & 1) << 31),
            ($c >> 1) | (($b & 1) << 31),
            ($d >> 1) | (($c & 1) << 31),
        );
    }

    my $input = $aad . ("\0" x (-length($aad) % 16))
              . $ciphertext . ("\0" x (-length($ciphertext) % 16))
              . pack('N4', 0, length($aad) * 8, 0, length($ciphertext) * 8);
    my $sum = "\0" x 16;
    for (my $pos = 0; $pos < length($input); $pos += 16) {
        my $x = $sum ^. substr($input, $pos, 16);
        $sum = "\0" x 16;
        # vec() numbers bits from the low end of each byte.
        for my $i (0 .. 127) {
            my $mask = chr(255 * vec($x, $i ^ 7, 1)) x 16;
            $sum ^.= $basis[$i] &. $mask;
        }
    }
    return $sum;
}

my sub check_inputs ($key, $nonce, $aad, $data, $tag_length) {
    check_key($key);
    for ($nonce, $aad, $data) {
        die "AES-GCM requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
    die "AES-GCM requires a 12-byte nonce" if length($nonce) != 12;
    die "AES-GCM authentication failed" if length($data) < $tag_length;
    die "AES-GCM input too large for a TLS record"
        if length($data) - $tag_length + 16 > 16640 || length($aad) > 65535;
}

# AES-128-GCM and AES-256-GCM for TLS 1.3 records. Supply a fresh
# 96-bit nonce for each record under a key.
sub seal ($key, $nonce, $aad, $plaintext) {
    check_inputs($key, $nonce, $aad, $plaintext, 0);
    my ($h, $mask, $stream) = material($key, $nonce, length($plaintext));
    my $ciphertext = $plaintext ^. $stream;
    return $ciphertext . ($mask ^. ghash($h, $aad, $ciphertext));
}

sub open ($key, $nonce, $aad, $ciphertext) {
    check_inputs($key, $nonce, $aad, $ciphertext, 16);
    my $tag = substr($ciphertext, -16, 16, '');
    my ($h, $mask, $stream) = material($key, $nonce, length($ciphertext));
    my $expected = $mask ^. ghash($h, $aad, $ciphertext);
    die "AES-GCM authentication failed" if unpack('%32C*', $tag ^. $expected);
    return $ciphertext ^. $stream;
}

1;
