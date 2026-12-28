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

# NIST AES-SBOX-FWD-G113-A32-D27-AD6 (Boyar and Peralta).
# https://github.com/usnistgov/Circuits/blob/master/data/slp/aes/old-2020/aes-sbox-fwd-g113-a32-d27-ad6.slp
# The circuit numbers bits from the MSB, our planes from the LSB.
# Inline gates used only once and keep the original names for the rest.
my sub sub_bytes ($x) {
    my ($U0, $U1, $U2, $U3, $U4, $U5, $U6, $U7) = reverse $x->@*;
    my $t1 = $U3 ^. $U5;
    my $t2 = $U0 ^. $U6;
    my $t3 = $U0 ^. $U3;
    my $t4 = $U0 ^. $U5;
    my $t5 = $U1 ^. $U2;
    my $t6 = $t5 ^. $U7;
    my $t7 = $t6 ^. $U3;
    my $t8 = $t2 ^. $t1;
    my $t9 = $t6 ^. $U0;
    my $t10 = $t6 ^. $U6;
    my $t11 = $t10 ^. $t4;
    my $t12 = $U4 ^. $t8;
    my $t13 = $t12 ^. $U5;
    my $t14 = $t12 ^. $U1;
    my $t15 = $t13 ^. $U7;
    my $t16 = $t13 ^. $t5;
    my $t17 = $t14 ^. $t3;
    my $t18 = $U7 ^. $t17;
    my $t19 = $t16 ^. $t17;
    my $t21 = $t5 ^. $t17;
    my $t24 = $t8 &. $t13;
    my $t29 = $t2 &. $t21;
    my $t34 = $t3 &. $t17;
    my $t36 = ($t1 &. $t19) ^. $t34;
    my $t38 = ($t4 &. $t16) ^. $t34;
    my $t43 = ((($t11 &. $t15) ^. $t24) ^. $t14) ^. $t36;
    my $t44 = ((($t7 &. $U7) ^. $t24) ^. $t38) ^. ($t16 ^. $t4);
    my $t45 = ((($t10 &. $t6) ^. $t29) ^. $t36) ^. ($t2 ^. $t21);
    my $t46 = ((($t9 &. $t18) ^. $t29) ^. $t38) ^. ($U0 ^. $t21);
    my $t47 = $t43 ^. $t44;
    my $t48 = $t43 &. $t45;
    my $t49 = $t46 ^. $t48;
    my $t51 = ($t47 &. $t49) ^. $t44;
    my $t55 = (($t44 ^. $t48) &. ($t45 ^. $t46)) ^. $t46;
    my $t58 = $t46 &. ($t49 ^. $t55);
    my $t59 = $t58 ^. ($t45 ^. $t55);
    my $t62 = $t47 ^. ($t51 &. ($t49 ^. $t58));
    my $t63 = $t62 ^. $t59;
    my $t64 = $t51 ^. $t55;
    my $t65 = $t51 ^. $t62;
    my $t66 = $t55 ^. $t59;
    my $t67 = $t64 ^. $t63;
    my $t68 = $t66 &. $t13;
    my $t71 = $t65 &. $t21;
    my $t80 = $t65 &. $t2;
    my $t83 = $t64 &. $t3;
    my $t86 = $t83 ^. ($t67 &. $t1);
    my $t87 = ($t59 &. $t11) ^. $t86;
    my $t88 = ($t66 &. $t8) ^. $t87;
    my $t89 = $t68 ^. ($t55 &. $U7);
    my $t91 = $t71 ^. ($t62 &. $t6);
    my $t93 = ($t67 &. $t19) ^. $t91;
    my $t95 = $t93 ^. (($t63 &. $t16) ^. ($t80 ^. $t89));
    my $t99 = $t89 ^. ($t71 ^. ($t51 &. $t18));
    my $S3 = $t88 ^. ($t91 ^. (($t59 &. $t15) ^. $t68));
    my $t100 = ($t64 &. $t17) ^. $t93;
    my $t101 = ($t51 &. $t9) ^. $t95;
    my $t102 = (($t62 &. $t10) ^. $t86) ^. $t99;
    my $S7 = ~. ($t80 ^. $t102);
    my $S0 = $t88 ^. $t100;
    my $S6 = ~. ($t95 ^. $t102);
    my $S4 = $t99 ^. $S3;
    my $S1 = ~. ($S3 ^. $t100);
    my $S2 = ~. (($t101 ^. ($t83 ^. $t100)) ^. ($t63 &. $t4));
    my $S5 = ($t87 ^. ($t55 &. $t7)) ^. $t101;
    return [$S7, $S6, $S5, $S4, $S3, $S2, $S1, $S0];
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

my sub shift_rows ($s, $n) {
    # Rotate each row by its index, in units of one byte position.
    my ($n2, $n3, $n4, $n5, $n8, $n10, $n12, $n15) = map { $_ * $n } 2, 3, 4, 5, 8, 10, 12, 15;
    for ($s->@*) {
        $_ = substr($_, 0, $n4)
           . substr($_, $n5, $n3) . substr($_, $n4, $n)
           . substr($_, $n10, $n2) . substr($_, $n8, $n2)
           . substr($_, $n15) . substr($_, $n12, $n3);
    }
}

my sub mix_columns ($s, $n) {
    # Each byte gets XORed with its column sum and twice the XOR of
    # itself and the byte below it (wrapping from row 3 to row 0).
    my $row = 4 * $n;
    my $half = 8 * $n;
    my @diff = map { $_ ^. (substr($_, $row) . substr($_, 0, $row)) } $s->@*;
    my @twice = @diff[7, 0 .. 6];
    $twice[$_] ^.= $diff[7] for 1, 3, 4;
    for my $i (0 .. 7) {
        $s->[$i] ^.= $twice[$i] ^. $diff[$i] ^. (substr($diff[$i], $half) . substr($diff[$i], 0, $half));
    }
}

my sub check_key ($key) {
    die "AES-GCM requires a 16- or 32-byte key"
        unless defined($key) && !ref($key) && !utf8::is_utf8($key)
            && (length($key) == 16 || length($key) == 32);
}

# Convert between AES column order and row order (an involution).
my @order = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15);

sub encrypt_blocks ($key, $blocks) {
    check_key($key);
    die "AES-GCM requires complete blocks"
        unless defined($blocks) && !ref($blocks) && !utf8::is_utf8($blocks)
            && length($blocks) && length($blocks) % 16 == 0;
    my $n = length($blocks) / 16;
    # Group matching byte positions from all blocks together in row
    # order so rotations operate on whole rows of the AES state.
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

# Each plane holds 16 byte positions in AES row order. One byte at
# each position carries the corresponding bit of eight counter blocks.
my sub broadcast ($bytes, $width) {
    my $bits = unpack 'b*', $bytes;
    $bits =~ tr/01/\x00\xff/;
    state $indices = [map {
        my $i = $_;
        [map { 8 * $_ + $i } @order]
    } 0 .. 7];
    my @bits = split //, $bits;
    $_ x= $width for @bits;
    return [map { join '', @bits[$_->@*] } $indices->@*];
}

my sub layout ($self, $n) {
    my $width = $n / 8;
    my @keys = map { broadcast($_, $width) } $self->{keys}->@*;
    # Lane zero encrypts the all-zero block for H. The remaining lanes
    # always start at J0 (counter 1) followed by the keystream.
    # Swap the outer and inner four lane index bits on output.
    my @counters = map { ($_ % 16) * ($n / 16) + int($_ / 16) } 0 .. $n - 1;
    for my $i (0 .. 7) {
        for my $byte (0, 1) {
            my $bits = pack 'b*', join '', map { ($_ >> (8 * $byte + $i)) & 1 } @counters;
            substr($keys[0][$i], (15 - 4 * $byte) * $width, $width) ^.= $bits;
        }
    }
    return \@keys;
}

my sub unpack_stream ($s, $n) {
    my $width = $n / 8;
    my @bits = map {
        my @row = unpack "(a$width)16", $_;
        unpack 'b*', join '', @row[@order]
    } $s->@*;
    $bits[0] =~ tr/01/\x00\x01/;
    $bits[1] =~ tr/01/\x00\x02/;
    $bits[2] =~ tr/01/\x00\x04/;
    $bits[3] =~ tr/01/\x00\x08/;
    $bits[4] =~ tr/01/\x00\x10/;
    $bits[5] =~ tr/01/\x00\x20/;
    $bits[6] =~ tr/01/\x00\x40/;
    $bits[7] =~ tr/01/\x00\x80/;
    my $bytes = shift @bits;
    $bytes |.= $_ for @bits;

    # Exchange the byte position with the low four lane bits, leaving
    # the middle index unchanged. Each swap moves (n - 1) * step bytes.
    for my $step (1, 2, 4, 8) {
        my $stripe = ("\0" x $step . "\xff" x $step) x ($n / 2);
        my $mask = ($stripe . ("\0" x ($n * $step))) x (8 / $step);
        my $offset = ($n - 1) * $step;
        my $swap = ($bytes ^. substr($bytes, $offset)) &. $mask;
        $bytes ^.= $swap;
        $bytes ^.= ("\0" x $offset) . substr($swap, 0, -$offset);
    }
    return $bytes;
}

sub new ($class, $key) {
    check_key($key);
    return bless { keys => [round_keys($key)], seen => 0 }, $class;
}

sub _material ($self, $nonce, $length) {
    # Use fixed multiples of 16 to bound the number of cached layouts.
    # Reserve two lanes for H and the tag mask.
    my $needed = 2 + int(($length + 15) / 16);
    my ($n) = grep { $_ >= $needed } 16, 32, 80, 144, 272, 528, 1040, 1056;
    my $width = $n / 8;
    my $keys = $self->{layouts}{$n} //= layout($self, $n);
    my $s = broadcast($nonce . ("\0" x 4), $width);
    my $mask = ("\xfe" . ("\xff" x ($width - 1))) x 16;
    for my $i (0 .. 7) {
        $s->[$i] &.= $mask;
        $s->[$i] ^.= $keys->[0][$i];
    }
    for my $round (1 .. $keys->$#*) {
        $s = sub_bytes($s);
        shift_rows($s, $width);
        mix_columns($s, $width) unless $round == $keys->$#*;
        $s->[$_] ^.= $keys->[$round][$_] for 0 .. 7;
    }
    my $bytes = unpack_stream($s, $n);
    $self->{h} //= substr($bytes, 0, 16);
    return (substr($bytes, 16, 16), substr($bytes, 32, $length));
}

# SP 800-38D, section 6.3. Multiply by H without indexing a table
# by bits of the running sum. MSB first, with x^128 = x^7+x^2+x+1.
my sub basis ($h) {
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
    return join '', @basis;
}

my sub product ($basis, $x) {
    # Spread each bit to a 16-byte mask, then XOR the selected products.
    my $bits = unpack 'B*', $x;
    $bits =~ tr/01/\x00\xff/;
    $bits = unpack 'b*', $bits;
    $bits =~ tr/01/\x00\x11/;
    $bits = unpack 'H*', $bits;
    $bits =~ tr/01/\x00\xff/;
    $bits &.= $basis;
    $bits ^.= substr($bits, $_, $_) for 1024, 512, 256, 128, 64, 32, 16;
    return substr($bits, 0, 16);
}

# Build a linear map from a whole batch of input blocks to 128
# output bits. Block j (counting from the end, starting at 1)
# contributes its product with H^j. Each row selects the input bits
# whose parity gives one output bit.
my sub masks ($self, $count) {
    my $h = $self->{h};
    my $basis = $self->{basis};
    my @powers = ($h);
    push @powers, product($basis, $powers[-1]) for 2 .. $count;
    my $bits = unpack 'B*', join '', reverse @powers;
    my $last = join '', map { scalar reverse $_ } unpack '(a128)*', $bits;
    # Output bit 127 is the reversed power with the three additional
    # reduction terms from bits 6, 1 and 0, within each 128-bit group.
    for my $shift (121, 126, 127) {
        my $mask = (("\0" x $shift) . ("\1" x (128 - $shift))) x $count;
        $last ^.= (("\0" x $shift) . $last) &. $mask;
    }
    # Advancing one output bit shifts the previous row right, with
    # feedback from row 127 at the four reduction taps. Keep the
    # groups separate and insert the next power bit at the left.
    my $keep = ("\0" . ("\1" x 127)) x $count;
    my $first = ("\1" . ("\0" x 127)) x $count;
    my $row = "\0" x length($bits);
    my @rows;
    for my $i (0 .. 126) {
        $row ^.= $last if $i == 0 || $i == 1 || $i == 2 || $i == 7;
        $row = (("\0" . $row) &. $keep) |. (substr($bits, $i) &. $first);
        push @rows, pack 'B*', $row;
    }
    push @rows, pack 'B*', $last;
    return \@rows;
}

my sub batch ($rows, $data) {
    $data = ("\0" x (64 - length($data))) . $data if length($data) < 64;
    my $len = length($data);
    my $full = $len == length($rows->[0]);
    # The suffix contains the lowest powers of H. A short final
    # batch can be zero-extended on the left without changing its sum.
    # Fold each row onto its largest power-of-two prefix, down to 64 bytes.
    my @sizes;
    for (my $size = 64; $size < $len; $size *= 2) {
        unshift @sizes, $size;
    }
    my $out = '';
    for my $row ($rows->@*) {
        my $x = $data &. ($full ? $row : substr($row, -$len));
        $x ^.= substr($x, $_, $_) for @sizes;
        $out .= substr($x, 0, 64);
    }
    # Finish all 128 rows in parallel. Only the first byte of each
    # group matters, so shifts crossing into the next group are harmless.
    # Repeat on the eight bits of each byte to get the output parities.
    $out ^.= substr($out, $_) for 32, 16, 8, 4, 2, 1;
    $out = unpack 'b*', join '', unpack '(a1x63)*', $out;
    $out ^.= substr($out, $_) for 4, 2, 1;
    return pack 'B*', join '', unpack '(a1x7)*', $out;
}

sub _ghash ($self, $aad, $ciphertext) {
    die "AES-GCM requires counter material before GHASH" unless defined $self->{h};
    my $input = $aad . ("\0" x (-length($aad) % 16))
              . $ciphertext . ("\0" x (-length($ciphertext) % 16))
              . pack('N4', 0, length($aad) * 8, 0, length($ciphertext) * 8);
    my $len = length($input);
    my $sum = "\0" x 16;
    my $basis = $self->{basis} //= basis($self->{h});
    # Small records and one-off keys need only the 2 KiB basis.
    if ($len <= 384 || $self->{seen} < 3) {
        ++$self->{seen} if $len > 384;
        for (my $pos = 0; $pos < $len; $pos += 16) {
            $sum = product($basis, $sum ^. substr($input, $pos, 16));
        }
        return $sum;
    }
    # Only grow through fixed sizes. Each includes a header block,
    # a partial block for the TLS type and the final length block.
    my $rows = $self->{rows};
    my $count = $len <= 67 * 16 ? 67 : $len <= 259 * 16 ? 259 : 1027;
    if (!$rows || length($rows->[0]) < $count * 16) {
        $self->{rows} = $rows = masks($self, $count);
    }
    my $width = length($rows->[0]);
    for (my $pos = 0; $pos < $len; $pos += $width) {
        my $part = substr($input, $pos, $width);
        $part ^.= $sum;
        $sum = batch($rows, $part);
    }
    return $sum;
}

my sub check_inputs ($key, $nonce, $aad, $data, $tag_length) {
    check_key($key) unless ref($key) eq __PACKAGE__;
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
    my $ctx = ref($key) ? $key : __PACKAGE__->new($key);
    my ($mask, $stream) = $ctx->_material($nonce, length($plaintext));
    my $ciphertext = $plaintext ^. $stream;
    return $ciphertext . ($mask ^. $ctx->_ghash($aad, $ciphertext));
}

sub open ($key, $nonce, $aad, $ciphertext) {
    check_inputs($key, $nonce, $aad, $ciphertext, 16);
    my $tag = substr($ciphertext, -16, 16, '');
    my $ctx = ref($key) ? $key : __PACKAGE__->new($key);
    my ($mask, $stream) = $ctx->_material($nonce, length($ciphertext));
    my $expected = $mask ^. $ctx->_ghash($aad, $ciphertext);
    die "AES-GCM authentication failed" if unpack('%32C*', $tag ^. $expected);
    return $ciphertext ^. $stream;
}

1;
