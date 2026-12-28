use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Digest::SHA qw(sha256);
use Math::BigInt;
use Test::More;
use Perl::Pure::TLS::ChaCha20Poly1305 ();

# Independent byte-oriented implementation of RFC 8439 section 2.5.
my sub number ($bytes) {
    return Math::BigInt->from_hex('0x' . unpack('H*', scalar reverse $bytes));
}

my sub reference ($key, $message) {
    my $p = Math::BigInt->new(2)->bpow(130)->bsub(5);
    my $r = number(substr($key, 0, 16));
    $r->band(Math::BigInt->from_hex('0x0ffffffc0ffffffc0ffffffc0fffffff'));
    my $h = Math::BigInt->new(0);
    for (my $i = 0; $i < length($message); $i += 16) {
        my $block = number(substr($message, $i, 16) . "\1");
        $h->badd($block)->bmul($r)->bmod($p);
    }
    $h->badd(number(substr($key, 16)));
    my $hex = substr($h->as_hex, 2);
    return scalar reverse pack 'H*', substr(('0' x 32) . $hex, -32);
}

my sub check_tag ($key, $message, $label) {
    my $expected = reference($key, $message);
    my $actual = Perl::Pure::TLS::ChaCha20Poly1305::_poly1305($key, $message);
    is unpack('H*', $actual), unpack('H*', $expected), $label;
}

# Exercise every possible final block length, both alone and after full blocks.
my $data = join '', map { sha256("message $_") } 0 .. 129;
for my $n (0 .. 33, 63, 64, 65, 255, 256, 257, 4096) {
    check_tag(sha256("key $n"), substr($data, 0, $n), "$n bytes");
}
for my $n (15, 16, 17, 32, 511, 512, 513) {
    check_tag("\xff" x 32, "\xff" x $n, "maximal clamped r and pad, $n bytes");
}
check_tag("\0" x 32, $data, 'zero multiplier and pad');
# With r = 4 the fold adds 5 to a low limb of 2^26 - 4. This leaves
# the second limb at 2^26. Exercise both sides of the final reduction.
my $four = "\4" . ("\0" x 31);
check_tag($four, ("\xff" x 9) . "\x3f" . ("\0" x 6), 'carry into the next word below p');
check_tag($four, "\xff" x 16, 'carry into the next word above p');
done_testing;
