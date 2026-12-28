use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::ChaCha20Poly1305;

use experimental qw(bitwise);

# RFC 8439, sections 2.1-2.4. Keep the 32-bit words unsigned. Sums
# below 2^33 are exactly representable even with 32-bit IVs and doubles.
use constant WORD => 4294967296;

my sub quarter_round ($state, $i, $j, $k, $l) {
    my ($a, $b, $c, $d) = $state->@[$i, $j, $k, $l];
    $a = ($a + $b) % WORD;
    $d ^= $a;
    $d = (($d & 0xffff) << 16) | ($d >> 16);
    $c = ($c + $d) % WORD;
    $b ^= $c;
    $b = (($b & 0xfffff) << 12) | ($b >> 20);
    $a = ($a + $b) % WORD;
    $d ^= $a;
    $d = (($d & 0xffffff) << 8) | ($d >> 24);
    $c = ($c + $d) % WORD;
    $b ^= $c;
    $b = (($b & 0x1ffffff) << 7) | ($b >> 25);
    $state->@[$i, $j, $k, $l] = ($a, $b, $c, $d);
}

my sub block ($initial, $counter) {
    $initial->[12] = $counter;
    my @x = $initial->@*;
    for (1 .. 10) {
        quarter_round(\@x, 0, 4,  8, 12);
        quarter_round(\@x, 1, 5,  9, 13);
        quarter_round(\@x, 2, 6, 10, 14);
        quarter_round(\@x, 3, 7, 11, 15);
        quarter_round(\@x, 0, 5, 10, 15);
        quarter_round(\@x, 1, 6, 11, 12);
        quarter_round(\@x, 2, 7,  8, 13);
        quarter_round(\@x, 3, 4,  9, 14);
    }
    return pack 'V16', map { ($x[$_] + $initial->[$_]) % WORD } 0 .. 15;
}

my sub crypt ($initial, $bytes) {
    my $stream = '';
    $stream .= block($initial, $_) for 1 .. int((length($bytes) + 63) / 64);
    return $bytes ^. substr($stream, 0, length($bytes));
}

# Poly1305 uses ten little-endian limbs in radix 2^13. All coefficients,
# including the folded high limbs, stay below 2 * 10 * 5 * 2^26 < 2^33.
use constant BASE => 1 << 13;

my sub limbs ($bytes) {
    $bytes .= "\0" x (18 - length $bytes);
    my @out;
    for my $i (0 .. 9) {
        my $offset = 13 * $i;
        my $word = unpack 'V', substr($bytes, int($offset / 8), 4);
        push @out, ($word >> ($offset % 8)) & (BASE - 1);
    }
    return @out;
}

my sub carry ($limbs) {
    my $carry = 0;
    for my $v ($limbs->@*) {
        $v += $carry;
        $carry = int($v / BASE);
        $v -= $carry * BASE;
    }
    return $carry;
}

# RFC 8439, section 2.5. Never use the same one-time key twice.
sub _poly1305 ($key, $message) {
    die "Poly1305 requires a 32-byte one-time key"
        unless defined($key) && !ref($key) && !utf8::is_utf8($key) && length($key) == 32;
    die "Poly1305 requires a byte string"
        unless defined($message) && !ref($message) && !utf8::is_utf8($message);
    my $mask = pack 'V4', 0x0fffffff, (0x0ffffffc) x 3;
    my @r = limbs(substr($key, 0, 16) &. $mask);
    my @h = (0) x 10;
    for (my $pos = 0; $pos < length($message); $pos += 16) {
        my @m = limbs(substr($message, $pos, 16) . "\1");
        my @product = (0) x 19;
        for my $i (0 .. 9) {
            my $v = $h[$i] + $m[$i];
            $product[$i + $_] += $v * $r[$_] for 0 .. 9;
        }

        # Fold 2^130 back into 5. The first carry fits in 21 bits, the
        # second in one bit. The third pass absorbs the last possible 5.
        $product[$_ - 10] += 5 * $product[$_] for 10 .. 18;
        @h = @product[0 .. 9];
        for (1 .. 3) {
            my $high = carry(\@h);
            $h[0] += 5 * $high;
        }
    }

    # Adding 5 overflows exactly when h >= 2^130 - 5. Select h mod p
    # before adding the pad s, then serialize just the low 128 bits.
    my @reduced = @h;
    $reduced[0] += 5;
    my $select = -carry(\@reduced);
    $h[$_] ^= ($h[$_] ^ $reduced[$_]) & $select for 0 .. 9;
    my @s = limbs(substr($key, 16, 16));
    $h[$_] += $s[$_] for 0 .. 9;
    carry(\@h);
    my $tag = "\0" x 16;
    for my $i (0 .. 127) {
        vec($tag, $i, 1) = ($h[int($i / 13)] >> ($i % 13)) & 1;
    }
    return $tag;
}

# RFC 8439, section 2.8. Counter zero supplies the one-time MAC key.
# Data encryption starts at counter one. Both byte lengths fit in 32 bits.
my sub tag ($initial, $aad, $ciphertext) {
    my $key = substr(block($initial, 0), 0, 32);
    my $input = $aad . ("\0" x (-length($aad) % 16))
              . $ciphertext . ("\0" x (-length($ciphertext) % 16))
              . pack('V4', length($aad), 0, length($ciphertext), 0);
    return _poly1305($key, $input);
}

my sub initial_state ($key, $nonce, $aad, $data, $tag_length) {
    for ($key, $nonce, $aad, $data) {
        die "ChaCha20-Poly1305 requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
    die "ChaCha20-Poly1305 requires a 32-byte key" if length($key) != 32;
    die "ChaCha20-Poly1305 requires a 12-byte nonce" if length($nonce) != 12;
    die "ChaCha20-Poly1305 authentication failed" if length($data) < $tag_length;
    die "ChaCha20-Poly1305 input too large for a TLS record"
        if length($data) - $tag_length + 16 > 16640 || length($aad) > 65535;
    return [unpack 'V16', 'expand 32-byte k' . $key . ("\0" x 4) . $nonce];
}

# The caller must supply a fresh 96-bit nonce for every record under a key.
sub seal ($key, $nonce, $aad, $plaintext) {
    my $initial = initial_state($key, $nonce, $aad, $plaintext, 0);
    my $ciphertext = crypt($initial, $plaintext);
    return $ciphertext . tag($initial, $aad, $ciphertext);
}

sub open ($key, $nonce, $aad, $ciphertext) {
    my $initial = initial_state($key, $nonce, $aad, $ciphertext, 16);
    my $tag = substr($ciphertext, -16, 16, '');
    my $expected = tag($initial, $aad, $ciphertext);
    die "ChaCha20-Poly1305 authentication failed" if unpack('%32C*', $tag ^. $expected);
    return crypt($initial, $ciphertext);
}

1;
