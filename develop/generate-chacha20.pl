use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

# Print the body of the double round in _block. Each line adds modulo
# 2^32, XORs the sum into another word and rotates that word to the left.
my sub quarter_round ($a, $b, $c, $d) {
    return <<"ROUND";
        $d ^= ($a = ($a + $b) % WORD), $d = (($d & 0xffff) << 16) | ($d >> 16);
        $b ^= ($c = ($c + $d) % WORD), $b = (($b & 0xfffff) << 12) | ($b >> 20);
        $d ^= ($a = ($a + $b) % WORD), $d = (($d & 0xffffff) << 8) | ($d >> 24);
        $b ^= ($c = ($c + $d) % WORD), $b = (($b & 0x1ffffff) << 7) | ($b >> 25);
ROUND
}

# RFC 8439, section 2.3.1. Four columns followed by four diagonals.
my @rounds = (
    [0, 4,  8, 12],
    [1, 5,  9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7,  8, 13],
    [3, 4,  9, 14],
);

print join "\n", map { quarter_round(map { '$x' . $_ } $_->@*) } @rounds;
