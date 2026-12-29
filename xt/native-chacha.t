use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Digest::SHA ();
use Perl::Pure::TLS::ChaCha20Poly1305 ();

plan skip_all => 'Set PURE_TLS_TEST_NATIVE=1 to test the embedded binary'
    unless $ENV{PURE_TLS_TEST_NATIVE};
require Perl::Pure::TLS::Native::Crypto;
my $native = Perl::Pure::TLS::Native::Crypto->new;

# Cover Poly1305 and ChaCha20 block boundaries, including the empty
# message and the final partial block of a full-size TLS record.
my $key = pack('C*', 0x80 .. 0x9f);
my $bytes = pack('C*', 0 .. 255) x 65;
my $digest = Digest::SHA->new(256);
my @valid;
for my $n (0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 4096, 16384, 16385, 16386) {
    my $plain = substr($bytes, 0, $n);
    my @args = ($key, pack('N3', 0x01020304, 0x05060708, $n), pack('Cnn', 23, 0x0303, $n + 16));
    my $expected = Perl::Pure::TLS::ChaCha20Poly1305::seal(@args, $plain);
    if ($n > 16385) {
        ok !eval { $native->chacha_seal(@args, $plain); 1 }, 'reject oversized plaintext';
        ok !eval { $native->chacha_open(@args, $expected); 1 }, 'reject authentic oversized ciphertext';
        next;
    }
    my $sealed = $native->chacha_seal(@args, $plain);
    ok !utf8::is_utf8($sealed) && $sealed eq $expected, "seal $n bytes like Perl";
    $digest->add($sealed);
    my $opened = $native->chacha_open(@args, $expected);
    ok defined($opened) && !utf8::is_utf8($opened) && $opened eq $plain, "open $n bytes sealed by Perl";
    @valid = (@args, $expected) if $n == 16385;
}
# SHA-256 of the concatenated ciphertexts and tags from Node.js
# crypto.createCipheriv('chacha20-poly1305', key, nonce).
is $digest->hexdigest, 'a037d9e1f704178fb355d095f035ca339fd827b6a1f5c73aaea72ca7c43a8bee',
    'independent ChaCha20-Poly1305 outputs';

for my $case (
    [0, 31, 'key'], [1, 11, 'nonce'], [2, 4, 'header'], [3, 16384, 'last ciphertext byte'],
    map { [3, 16385 + $_, "tag byte $_"] } 0 .. 15
) {
    my ($field, $offset, $name) = $case->@*;
    my @args = @valid;
    vec($args[$field], $offset, 8) ^= 1;
    my $got = eval { $native->chacha_open(@args) };
    like $@, qr/ChaCha20-Poly1305 authentication failed/, "reject changed $name";
    is $got, undef, 'no plaintext returned';
}
ok $native->chacha_open(@valid) eq substr($bytes, 0, 16385), 'valid record still opens';
ok !eval { $native->chacha_open(@valid[0 .. 2], 'x' x 15); 1 }, 'reject a truncated tag';

for my $op (qw(chacha_seal chacha_open)) {
    my @args = @valid;
    $args[3] = substr($bytes, 0, 16385) if $op eq 'chacha_seal';
    for my $case ([0, 'k' x 16], [1, 'n' x 11], [2, 'h' x 6], [3, undef], [3, []], [3, "\x{100}" x 32]) {
        local $args[$case->[0]] = $case->[1];
        ok !eval { $native->$op(@args); 1 }, "$op rejects malformed field $case->[0]";
    }
}
done_testing;
