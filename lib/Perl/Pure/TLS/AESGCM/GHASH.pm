use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::AESGCM::GHASH;

use experimental qw(bitwise);

use Exporter 'import';
our @EXPORT_OK = qw(_ghash);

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

# Empirical thresholds, not GCM requirements. Count only inputs
# larger than 384 padded bytes, saturating at the ninth such input.
# Return zero to use the basis directly. Otherwise request a minimum
# table size in blocks and reuse any larger table already built.
use constant DIRECT_RECORDS => 3;
use constant STARTUP_RECORDS => 8;

sub prefer_tables ($ctx) {
    $ctx->{seen} = DIRECT_RECORDS;
}

my sub table_blocks ($self, $len) {
    return 0 if $len <= 384;
    ++$self->{seen} if $self->{seen} <= STARTUP_RECORDS;
    return 0 if $len < 4096 && $self->{seen} <= DIRECT_RECORDS && !$self->{rows};

    # Fit a 1 KiB record in one pass. For larger records, start
    # with a cheaper table until repeated use pays for expansion.
    return 72 if $len <= 72 * 16;
    return 24 if $self->{seen} <= STARTUP_RECORDS;
    # Cap masks at about 1 MiB per traffic key.
    return $len <= 264 * 16 ? 264 : 520;
}

sub _ghash ($self, $aad, $ciphertext) {
    die "AES-GCM requires counter material before GHASH" unless defined $self->{h};
    my $input = $aad . ("\0" x (-length($aad) % 16))
              . $ciphertext . ("\0" x (-length($ciphertext) % 16))
              . pack('N4', 0, length($aad) * 8, 0, length($ciphertext) * 8);
    my $len = length($input);
    my $sum = "\0" x 16;
    my $basis = $self->{basis} //= basis($self->{h});
    my $count = table_blocks($self, $len);
    if (!$count) {
        for (my $pos = 0; $pos < $len; $pos += 16) {
            $sum = product($basis, $sum ^. substr($input, $pos, 16));
        }
        return $sum;
    }
    my $rows = $self->{rows};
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

1;
