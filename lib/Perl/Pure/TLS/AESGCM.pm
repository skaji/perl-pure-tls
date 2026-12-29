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
# Use one expression for the gates to reduce interpreter overhead.
# SubWord runs the same circuit on four bytes with no round keys.
my sub rounds ($x, $width = 0, $keys = []) {
    my ($U0, $U1, $U2, $U3, $U4, $U5, $U6, $U7) = reverse $x->@*;
    my ($n2, $n3, $n4, $n5, $n8, $n10, $n12, $n15) = map { $_ * $width } 2, 3, 4, 5, 8, 10, 12, 15;
    my ($t1, $t2, $t3, $t4, $t5, $t6, $t7, $t8, $t9);
    my ($t10, $t11, $t12, $t13, $t14, $t15, $t16, $t17, $t18);
    my ($t19, $t21, $t24, $t29, $t34, $t36, $t38, $t43, $t44);
    my ($t45, $t46, $t47, $t48, $t49, $t51, $t55, $t58, $t59);
    my ($t62, $t63, $t64, $t65, $t66, $t67, $t68, $t71, $t80);
    my ($t83, $t86, $t87, $t88, $t89, $t91, $t93, $t95, $t99);
    my ($t100, $t101, $t102);
    my ($S0, $S1, $S2, $S3, $S4, $S5, $S6, $S7);
    for (my $round = 1; ; ++$round) {
        ($t1 = $U3 ^. $U5),
        ($t2 = $U0 ^. $U6),
        ($t3 = $U0 ^. $U3),
        ($t4 = $U0 ^. $U5),
        ($t5 = $U1 ^. $U2),
        ($t6 = $t5 ^. $U7),
        ($t7 = $t6 ^. $U3),
        ($t8 = $t2 ^. $t1),
        ($t9 = $t6 ^. $U0),
        ($t10 = $t6 ^. $U6),
        ($t11 = $t10 ^. $t4),
        ($t12 = $U4 ^. $t8),
        ($t13 = $t12 ^. $U5),
        ($t14 = $t12 ^. $U1),
        ($t15 = $t13 ^. $U7),
        ($t16 = $t13 ^. $t5),
        ($t17 = $t14 ^. $t3),
        ($t18 = $U7 ^. $t17),
        ($t19 = $t16 ^. $t17),
        ($t21 = $t5 ^. $t17),
        ($t24 = $t8 &. $t13),
        ($t29 = $t2 &. $t21),
        ($t34 = $t3 &. $t17),
        ($t36 = ($t1 &. $t19) ^. $t34),
        ($t38 = ($t4 &. $t16) ^. $t34),
        ($t43 = ((($t11 &. $t15) ^. $t24) ^. $t14) ^. $t36),
        ($t44 = ((($t7 &. $U7) ^. $t24) ^. $t38) ^. ($t16 ^. $t4)),
        ($t45 = ((($t10 &. $t6) ^. $t29) ^. $t36) ^. ($t2 ^. $t21)),
        ($t46 = ((($t9 &. $t18) ^. $t29) ^. $t38) ^. ($U0 ^. $t21)),
        ($t47 = $t43 ^. $t44),
        ($t48 = $t43 &. $t45),
        ($t49 = $t46 ^. $t48),
        ($t51 = ($t47 &. $t49) ^. $t44),
        ($t55 = (($t44 ^. $t48) &. ($t45 ^. $t46)) ^. $t46),
        ($t58 = $t46 &. ($t49 ^. $t55)),
        ($t59 = $t58 ^. ($t45 ^. $t55)),
        ($t62 = $t47 ^. ($t51 &. ($t49 ^. $t58))),
        ($t63 = $t62 ^. $t59),
        ($t64 = $t51 ^. $t55),
        ($t65 = $t51 ^. $t62),
        ($t66 = $t55 ^. $t59),
        ($t67 = $t64 ^. $t63),
        ($t68 = $t66 &. $t13),
        ($t71 = $t65 &. $t21),
        ($t80 = $t65 &. $t2),
        ($t83 = $t64 &. $t3),
        ($t86 = $t83 ^. ($t67 &. $t1)),
        ($t87 = ($t59 &. $t11) ^. $t86),
        ($t88 = ($t66 &. $t8) ^. $t87),
        ($t89 = $t68 ^. ($t55 &. $U7)),
        ($t91 = $t71 ^. ($t62 &. $t6)),
        ($t93 = ($t67 &. $t19) ^. $t91),
        ($t95 = $t93 ^. (($t63 &. $t16) ^. ($t80 ^. $t89))),
        ($t99 = $t89 ^. ($t71 ^. ($t51 &. $t18))),
        ($S3 = $t88 ^. ($t91 ^. (($t59 &. $t15) ^. $t68))),
        ($t100 = ($t64 &. $t17) ^. $t93),
        ($t101 = ($t51 &. $t9) ^. $t95),
        ($t102 = (($t62 &. $t10) ^. $t86) ^. $t99),
        ($S7 = ~. ($t80 ^. $t102)),
        ($S0 = $t88 ^. $t100),
        ($S6 = ~. ($t95 ^. $t102)),
        ($S4 = $t99 ^. $S3),
        ($S1 = ~. ($S3 ^. $t100)),
        ($S2 = ~. (($t101 ^. ($t83 ^. $t100)) ^. ($t63 &. $t4))),
        ($S5 = ($t87 ^. ($t55 &. $t7)) ^. $t101);

        # Key expansion invokes SubBytes alone. The last round of
        # encryption also stops here. The caller combines ShiftRows
        # and AddRoundKey with conversion to ordinary byte order.
        return [$S7, $S6, $S5, $S4, $S3, $S2, $S1, $S0] if $round > $keys->$#*;

        # Let x denote a plane after ShiftRows and r a one-row
        # rotation. For d = x XOR r(x), MixColumns is
        # r(x) XOR r(r(d)) XOR xtime(d). The high bit of d
        # contributes to bits 0, 1, 3 and 4 in xtime(d).
        my @d;
        for ($S7, $S6, $S5, $S4, $S3, $S2, $S1, $S0) {
            my $shifted = substr($_, 0, $n4)
                . substr($_, $n5, $n3) . substr($_, $n4, $width)
                . substr($_, $n10, $n2) . substr($_, $n8, $n2)
                . substr($_, $n15) . substr($_, $n12, $n3);
            $_ = substr($shifted, $n4) . substr($shifted, 0, $n4);
            push @d, $shifted ^. $_;
        }
        my $k = $keys->[$round];
        $U7 = $S7 ^. $k->[0] ^. $d[7] ^. (substr($d[0], $n8) . substr($d[0], 0, $n8));
        $U6 = $S6 ^. $k->[1] ^. $d[0] ^. $d[7] ^. (substr($d[1], $n8) . substr($d[1], 0, $n8));
        $U5 = $S5 ^. $k->[2] ^. $d[1] ^. (substr($d[2], $n8) . substr($d[2], 0, $n8));
        $U4 = $S4 ^. $k->[3] ^. $d[2] ^. $d[7] ^. (substr($d[3], $n8) . substr($d[3], 0, $n8));
        $U3 = $S3 ^. $k->[4] ^. $d[3] ^. $d[7] ^. (substr($d[4], $n8) . substr($d[4], 0, $n8));
        $U2 = $S2 ^. $k->[5] ^. $d[4] ^. (substr($d[5], $n8) . substr($d[5], 0, $n8));
        $U1 = $S1 ^. $k->[6] ^. $d[5] ^. (substr($d[6], $n8) . substr($d[6], 0, $n8));
        $U0 = $S0 ^. $k->[7] ^. $d[6] ^. (substr($d[7], $n8) . substr($d[7], 0, $n8));
    }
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
        # Replicate each bit to a full byte in all four positions.
        my $word = unpack 'N', $last;
        my $input = [map { pack 'N', (($word >> $_) & 0x01010101) * 255 } 0 .. 7];
        $words[0] ^.= bytes(rounds($input));
        $words[$_] ^.= $words[$_ - 1] for 1 .. 3;
        push @keys, join '', @words;
    }
    return @keys;
}

my sub check_key ($key) {
    die "AES-GCM requires a 16- or 32-byte key"
        unless defined($key) && !ref($key) && !utf8::is_utf8($key)
            && (length($key) == 16 || length($key) == 32);
}

# Convert between AES column order and row order (an involution).
my @order = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15);

# ShiftRows in the last round is part of the output permutation.
my @final = (0, 5, 10, 15, 1, 6, 11, 12, 2, 7, 8, 13, 3, 4, 9, 14);

# Each plane holds 16 byte positions in AES row order. One byte at
# each position carries the corresponding bit of eight counter blocks.
my sub broadcast ($bytes, $width) {
    my $bits = unpack 'b*', $bytes;
    $bits =~ tr/01/\x00\xff/;
    my @bits = split //, $bits;
    # Each offset is eight times the byte position in @order. Repeating
    # directly into the plane avoids expanding 128 intermediate strings.
    return [map {
        ($bits[$_]      x $width) . ($bits[$_ + 32] x $width) . ($bits[$_ + 64] x $width) . ($bits[$_ +  96] x $width)
      . ($bits[$_ +  8] x $width) . ($bits[$_ + 40] x $width) . ($bits[$_ + 72] x $width) . ($bits[$_ + 104] x $width)
      . ($bits[$_ + 16] x $width) . ($bits[$_ + 48] x $width) . ($bits[$_ + 80] x $width) . ($bits[$_ + 112] x $width)
      . ($bits[$_ + 24] x $width) . ($bits[$_ + 56] x $width) . ($bits[$_ + 88] x $width) . ($bits[$_ + 120] x $width)
    } 0 .. 7];
}

sub encrypt_blocks ($key, $blocks) {
    check_key($key);
    die "AES-GCM requires complete blocks"
        unless defined($blocks) && !ref($blocks) && !utf8::is_utf8($blocks)
            && length($blocks) && length($blocks) % 16 == 0;
    my $n = length($blocks) / 16;
    # Group matching byte positions from all blocks together in row
    # order so rotations operate on whole rows of the AES state.
    my @keys = round_keys($key);
    my @rounds = (undef, map { broadcast($keys[$_], $n) } 1 .. $#keys - 1);
    my @data = unpack 'C*', $blocks ^. ($keys[0] x $n);
    my @indices;
    for my $pos (@order) {
        push @indices, map { 16 * $_ + $pos } 0 .. $n - 1;
    }
    my $s = rounds(planes(pack 'C*', @data[@indices]), $n, \@rounds);
    my @row = unpack "(a$n)16", bytes($s);
    @data[@indices] = unpack 'C*', join '', @row[@final[@order]];
    return pack('C*', @data) ^. ($keys[-1] x $n);
}

# Store counters in groups of 16. Group j holds counters
# j + k * (n / 16) for k in 0..15, matching the transpose on output.
# For a batch of records each group holds 16/count lanes per record.
# Eleven planes suffice for up to 1056 counters per record.
my sub counter_planes ($n, $count) {
    my $groups = $n / 16;
    my @first = map { ($_ % (16 / $count)) * $groups } 0 .. 15;
    my @slice = map {
        my $bit = $_;
        unpack 'v', pack 'b*', join '', map { ($_ >> $bit) & 1 } @first
    } 0 .. 10;
    my @planes = ('') x 11;
    for (1 .. $groups) {
        # Increment all 16 counters together for the next group.
        my $carry = 0xffff;
        for my $i (0 .. 10) {
            $planes[$i] .= pack 'v', $slice[$i];
            my $next = $slice[$i] & $carry;
            $slice[$i] ^= $carry;
            $carry = $next;
        }
    }
    return \@planes;
}

my sub layout ($self, $n, $count) {
    my $width = $n / 8;
    my @keys = map { broadcast($self->{keys}[$_], $width) } 0 .. $self->{keys}->$#* - 1;
    # The counter permutation depends only on the public batch size.
    # Lane zero encrypts the all-zero block for H. The remaining lanes
    # always start at J0 (counter 1) followed by the keystream.
    state %counters;
    my $planes = $counters{$count}{$n} //= counter_planes($n, $count);
    for my $i (0 .. 7) {
        substr($keys[0][$i], 15 * $width, $width) ^.= $planes->[$i];
        substr($keys[0][$i], 11 * $width, $width) ^.= $planes->[8 + $i] if $i < 3;
    }

    return \@keys;
}

my sub unpack_stream ($s, $n) {
    my $width = $n / 8;
    my @bits = map {
        my @row = unpack "(a$width)16", $_;
        unpack 'b*', join '', @row[@final]
    } $s->@*;
    my $bytes = ($bits[0] &. ("\x01" x (16 * $n)))
        |. ($bits[1] =~ tr/01/\x00\x02/r)
        |. ($bits[2] =~ tr/01/\x00\x04/r)
        |. ($bits[3] =~ tr/01/\x00\x08/r)
        |. ($bits[4] =~ tr/01/\x00\x10/r)
        |. ($bits[5] =~ tr/01/\x00\x20/r)
        |. ($bits[6] =~ tr/01/\x00\x40/r)
        |. ($bits[7] =~ tr/01/\x00\x80/r);
    # Exchange the byte position with the low four lane bits, leaving
    # the middle index unchanged. Each swap moves (n - 1) * step bytes.
    # The table depends only on the public batch sizes.
    state %masks;
    my $table = $masks{$n} //= [map {
        my $step = $_;
        my $stripe = ("\0" x $step . "\xff" x $step) x ($n / 2);
        my $mask = ($stripe . ("\0" x ($n * $step))) x (8 / $step);
        my $offset = ($n - 1) * $step;
        [$offset, substr($mask, 0, -$offset)]
    } 1, 2, 4, 8];
    for my $entry ($table->@*) {
        my ($offset, $mask) = $entry->@*;
        my $swap = ($bytes ^. substr($bytes, $offset)) &. $mask;
        $bytes = $bytes ^. $swap ^. (("\0" x $offset) . $swap);
    }
    return $bytes;
}

sub new ($class, $key) {
    check_key($key);
    return bless { keys => [round_keys($key)], seen => 0 }, $class;
}

my sub counters ($self, $nonce, $n, $count, $seq) {
    my $width = $n / 8;
    my $keys = $self->{layouts}{$count}{$n} //= layout($self, $n, $count);
    my $s = broadcast($nonce . ("\0" x 4), $width);
    my $lanes = 16 / $count;
    my $groups = $n / 16;
    # Only the public sequence number changes between these records.
    # Each increment can affect positions 11, 10, 9 and 8 of the nonce,
    # at positions 14, 10, 6 and 2 in row order.
    for my $j (1 .. $count - 1) {
        my $select = pack('v', ((1 << $lanes) - 1) << ($lanes * $j)) x $groups;
        my $diff = $seq ^ ($seq + $j);
        for (my $i = 0; $diff; ++$i, $diff >>= 1) {
            next unless $diff & 1;
            my $pos = $order[11 - int($i / 8)];
            substr($s->[$i % 8], $pos * $width, $width) ^.= $select;
        }
    }
    # First lane of each record encrypts the all-zero block for H.
    my $zero = $count == 1 ? "\xfe\xff" : $count == 2 ? "\xfe\xfe"
             : $count == 4 ? "\xee\xee" : "\xaa\xaa";
    my $mask = ($zero . ("\xff" x ($width - 2))) x 16;
    for my $i (0 .. 7) {
        $s->[$i] = ($s->[$i] &. $mask) ^. $keys->[0][$i];
    }
    $s = rounds($s, $width, $keys);
    my $bytes = unpack_stream($s, $n) ^. ($self->{keys}[-1] x $n);
    $self->{h} //= substr($bytes, 0, 16);
    return $bytes;
}

sub _material ($self, $nonce, $length) {
    # Use fixed multiples of 16 to bound the number of cached layouts.
    # Reserve two lanes for H and the tag mask.
    my $needed = 2 + int(($length + 15) / 16);
    my ($n) = grep { $_ >= $needed } 16, 32, 80, 144, 272, 528, 1040, 1056;
    my $bytes = counters($self, $nonce, $n, 1, 0);
    return (substr($bytes, 16, 16), substr($bytes, 32, $length));
}

# Interleave two or four consecutive TLS nonces in each group of
# 16 lanes. The transpose returns a separate H, tag mask and stream
# for every record. Fixed capacities bound all per-key layouts.
sub _batch_material ($self, $nonce, $seq, $count, $length) {
    die "Unsupported AES-GCM batch" unless ($count == 2 || $count == 4 || ($count == 8 && $length <= 4097))
        && $length >= 1025 && $length <= 16385 && $seq >= 0 && $seq <= 0xffffffff - $count;
    my ($capacity) = grep { $_ >= $length } 1025, 2049, 4097, 8193, 16385;
    my $lanes = 16 / $count;
    my $needed = 2 + int(($capacity + 15) / 16);
    my $n = 16 * int(($needed + $lanes - 1) / $lanes);
    return ($n * 16 / $count, counters($self, $nonce, $n, $count, $seq));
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
    # Store the 128 contributions in 16 copies of the input's bit
    # order. One extra zero per copy makes offset 129*j+i congruent
    # to i+j modulo 16. Keep the corresponding output byte there.
    # Every input bit now meets all 16 output bytes once. The index
    # permutation is public and shared across traffic keys.
    state $order = [map {
        my $j = $_;
        (map { 16 * $_ + (($_ + $j) % 16) } 0 .. 127), 2048
    } 0 .. 15];
    my @values = unpack 'C*', join '', @basis, "\0";
    return pack 'C*', @values[$order->@*];
}

my sub product ($basis, $x) {
    my $bits = unpack 'B*', $x;
    $bits =~ tr/01/\x00\xff/;
    my $selected = $basis &. (($bits . "\0") x 16);
    $selected ^.= substr($selected, $_, $_) for 2048, 1024, 512, 256, 128, 64, 32, 16;
    return substr($selected, 0, 16);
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
    # After tap 7 the recurrence only shifts. Advance each of eight
    # interleaved sequences in whole bytes. For i >= 15 the new first
    # byte is bits 127-i through 134-i of row 127 in every block.
    my $keep_bytes = ("\0" . ("\xff" x 15)) x $count;
    my $first_byte = ("\xff" . ("\0" x 15)) x $count;
    # Left-pad both masks and data so a short input can always use
    # the suffix of the same table, even across tile boundaries.
    my $pad = "\0" x (-16 * $count % 129);
    my (@groups, @recent, @align);
    for my $i (0 .. 127) {
        my $packed;
        if ($i < 15) {
            $row ^.= $last if $i == 0 || $i == 1 || $i == 2 || $i == 7;
            $row = (("\0" . $row) &. $keep) |. (substr($bits, $i) &. $first);
            $packed = pack 'B*', $row;
        } else {
            my $offset = 127 - $i;
            my $last_row = $align[$offset % 8] //= pack 'B*', substr($last, $offset % 8);
            $packed = (("\0" . $recent[$i % 8]) &. $keep_bytes)
                    |. (substr($last_row, int($offset / 8)) &. $first_byte);
        }
        $recent[$i % 8] = $packed;
        my $group = $groups[int($i / 64)] //= [];
        my $j = 0;
        $group->[$j++] .= $_ for unpack '(a129)*', $pad . $packed;
    }
    # Rotate each column c by c rows in a 64-row, 129-byte tile.
    # Since 129 mod 64 is one, byte 129*r+c now contributes to
    # output bit (r+c) % 64. Column 128 needs no rotation.
    for my $step (1, 2, 4, 8, 16, 32) {
        my $stripe = ("\0" x $step) . ("\xff" x $step);
        my $mask = (($stripe x (64 / $step)) . "\0") x 64;
        my $shift = 129 * $step;
        for my $r (@groups) {
            for my $m ($r->@*) {
                my $rot = substr($m, $shift) . substr($m, 0, $shift);
                $m ^.= (($m ^. $rot) &. $mask);
            }
        }
    }
    return { groups => \@groups, width => $count * 16 };
}

my sub batch ($table, $data) {
    $data = ("\0" x (-length($data) % 129)) . $data;
    # Reuse one expanded chunk across both halves of the output.
    my @chunks = unpack '(a129)*', $data;
    my ($upper, $lower) = $table->{groups}->@*;
    my $i = $upper->@* - @chunks;
    my ($hi, $lo) = ('', '');
    for (@chunks) {
        my $v = $_ x 64;
        $hi = $hi ^. ($upper->[$i] &. $v);
        $lo = $lo ^. ($lower->[$i] &. $v);
        ++$i;
    }
    # Fold 129 groups of 64 bytes. Merge the final group into the
    # first before halving the remaining 128 groups.
    my $out = '';
    for my $x ($hi, $lo) {
        $x ^.= substr($x, $_, $_) for 8192, 4096, 2048, 1024, 512, 256, 128, 64;
        $out .= substr($x, 0, 64);
    }
    # Fold each byte's parity into its least significant bit. The
    # three shifts move at most seven bits in total, so neighboring
    # bytes cannot affect these bits. B* uses just the low bit of
    # each input byte. Use a native integer on either Perl width.
    use integer;
    my @words = unpack 'j*', $out;
    for (@words) {
        $_ ^= $_ >> 4;
        $_ ^= $_ >> 2;
        $_ ^= $_ >> 1;
    }
    return pack 'B*', pack 'j*', @words;
}

sub _ghash ($self, $aad, $ciphertext) {
    die "AES-GCM requires counter material before GHASH" unless defined $self->{h};
    my $input = $aad . ("\0" x (-length($aad) % 16))
              . $ciphertext . ("\0" x (-length($ciphertext) % 16))
              . pack('N4', 0, length($aad) * 8, 0, length($ciphertext) * 8);
    my $len = length($input);
    my $sum = "\0" x 16;
    my $basis = $self->{basis} //= basis($self->{h});
    # Keep the 2 KiB basis for short records. For inputs of 4 KiB or
    # more even one record can amortize a small mask table. Defer
    # the much larger tables until the ninth nontrivial record.
    ++$self->{seen} if $len > 384 && $self->{seen} <= 8;
    if ($len <= 384 || ($len < 4096 && $self->{seen} <= 3 && !$self->{rows})) {
        for (my $pos = 0; $pos < $len; $pos += 16) {
            $sum = product($basis, $sum ^. substr($input, $pos, 16));
        }
        return $sum;
    }
    my $rows = $self->{rows};
    # Stop at 520 blocks (about 1 MiB of masks per traffic key).
    my $count = $len <= 72 * 16 ? 72
              : $self->{seen} <= 8 ? 24
              : $len <= 264 * 16 ? 264 : 520;
    if (!$rows || $rows->{width} < $count * 16) {
        $self->{rows} = $rows = masks($self, $count);
    }
    my $width = $rows->{width};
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
    my $ctx = ref($key) ? $key : __PACKAGE__->new($key);
    my ($mask, $stream) = $ctx->_material($nonce, length($ciphertext) - 16);
    return $ctx->_open_with($mask, $stream, $aad, $ciphertext);
}

sub _open_with ($ctx, $mask, $stream, $aad, $ciphertext) {
    my $tag = substr($ciphertext, -16, 16, '');
    my $expected = $mask ^. $ctx->_ghash($aad, $ciphertext);
    die "AES-GCM authentication failed" if unpack('%32C*', $tag ^. $expected);
    return $ciphertext ^. $stream;
}

1;
