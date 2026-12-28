use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Digest::SHA qw(sha256_hex);
use Perl::Pure::TLS::ChaCha20Poly1305 ();

my sub bytes (@hex) { return pack 'H*', join '', @hex }

# RFC 8439, section 2.5.2. The last Poly1305 block is only two bytes.
my $poly_key = bytes(qw(85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b));
my $mac = Perl::Pure::TLS::ChaCha20Poly1305::_poly1305($poly_key, 'Cryptographic Forum Research Group');
is unpack('H*', $mac), 'a8061dc1305136c6c22b8baf0c0127a9', 'Poly1305 partial final block';
eval { Perl::Pure::TLS::ChaCha20Poly1305::_poly1305(substr($poly_key, 1), '') };
like $@, qr/one-time key/, 'reject short Poly1305 key';
eval { Perl::Pure::TLS::ChaCha20Poly1305::_poly1305($poly_key, "\x{100}") };
like $@, qr/byte string/, 'reject wide Poly1305 input';

# RFC 8439, Appendix A.3, cases 5-11. Exercise carries at 128 and 130
# bits and the final reduction on both sides of the modulus.
my sub low ($byte) { return chr($byte) . ("\0" x 15) }
my $ones = "\xff" x 16;
my $r = bytes('01000000000000000400000000000000');
my $wide = bytes(qw(
    e33594d7505e43b90000000000000000
    3394d7505e4379cd0100000000000000
    00000000000000000000000000000000
));
for my $case (
    [5,  low(2), low(0), $ones, low(3)],
    [6,  low(2), $ones, low(2), low(3)],
    [7,  low(1), low(0), $ones . "\xf0" . ("\xff" x 15) . low(0x11), low(5)],
    [8,  low(1), low(0), $ones . "\xfb" . ("\xfe" x 15) . ("\1" x 16), low(0)],
    [9,  low(2), low(0), "\xfd" . ("\xff" x 15), "\xfa" . ("\xff" x 15)],
    [10, $r, low(0), $wide . low(1), bytes('14000000000000005500000000000000')],
    [11, $r, low(0), $wide, low(0x13)],
) {
    my ($id, $r, $s, $message, $expected) = $case->@*;
    my $actual = Perl::Pure::TLS::ChaCha20Poly1305::_poly1305($r . $s, $message);
    is unpack('H*', $actual), unpack('H*', $expected), "Poly1305 A.3 vector $id";
}

# RFC 8439, section 2.3.2. Encrypt zeros to recover counter block 1.
my $stream = Perl::Pure::TLS::ChaCha20Poly1305::seal(
    pack('C*', 0 .. 31), bytes('000000090000004a00000000'), '', "\0" x 64
);
is unpack('H*', substr($stream, 0, 64)), join('', qw(
    10f1e7e4d13b5915500fdd1fa32071c4
    c7d1f4c733c068030422aa9ac3d46c4e
    d2826446079faa0914c2d705d98b02a2
    b5129cd1de164eb9cbd083e8a2503c4e
)), 'ChaCha20 block function';

# Node.js crypto.createCipheriv('chacha20', key, counterLE || nonce).
# All ones in the key, counter and nonce force sums beyond 32 bits.
my $state = [unpack 'V16', 'expand 32-byte k' . ("\xff" x 48)];
my $block = Perl::Pure::TLS::ChaCha20Poly1305::_block($state, 0xffffffff);
is unpack('H*', $block), join('', qw(
    d72b21cfa4b6b0c41d61f62b8a11159c
    6a4f63bc56c2035796c7ad37811121bb
    ec56d54a530f3a933dd28a50feb23bfa
    f64f405be985f3718bdf4683e96be749
)), 'ChaCha20 block with maximum word values';

# RFC 8439, section 2.8.2.
my $key = pack 'C*', 0x80 .. 0x9f;
my $nonce = bytes('070000004041424344454647');
my $aad = bytes('50515253c0c1c2c3c4c5c6c7');
my $plaintext = bytes(qw(
    4c616469657320616e642047656e746c
    656d656e206f662074686520636c6173
    73206f66202739393a20496620492063
    6f756c64206f6666657220796f75206f
    6e6c79206f6e652074697020666f7220
    746865206675747572652c2073756e73
    637265656e20776f756c642062652069
    742e
));
my $sealed = bytes(qw(
    d31a8d34648e60db7b86afbc53ef7ec2
    a4aded51296e08fea9e2b5a736ee62d6
    3dbea45e8ca9671282fafb69da92728b
    1a71de0a9e060b2905d6a5b67ecd3b36
    92ddbd7f2d778b8c9803aee328091b58
    fab324e4fad675945585808b4831d7bc
    3ff4def08e4b7a9de576d26586cec64b
    6116
    1ae10b594f09e26a7e902ecbd0600691
));
my $result = Perl::Pure::TLS::ChaCha20Poly1305::seal($key, $nonce, $aad, $plaintext);
is unpack('H*', $result), unpack('H*', $sealed), 'seal with RFC 8439 inputs';
my $opened = Perl::Pure::TLS::ChaCha20Poly1305::open($key, $nonce, $aad, $sealed);
is unpack('H*', $opened), unpack('H*', $plaintext), 'open RFC 8439 ciphertext';

# Compare each batch and its scalar tail with consecutive counter blocks.
# Reuse the state so a stale counter cannot affect the next stream.
my $initial = [unpack 'V16', 'expand 32-byte k' . $key . ("\0" x 4) . $nonce];
my $expected_stream = join '', map {
    Perl::Pure::TLS::ChaCha20Poly1305::_block($initial, $_)
} 1 .. 260;
for my $boundary (128, 256, 31 * 64, 4096, 72 * 64, 8192, 144 * 64, 16384) {
    for my $n ($boundary - 1, $boundary, $boundary + 1) {
        my $actual = Perl::Pure::TLS::ChaCha20Poly1305::_crypt($initial, "\0" x $n);
        ok $actual eq substr($expected_stream, 0, $n), "ChaCha20 counter order at $n bytes";
    }
}

# SHA-256 of each ciphertext and tag from Node's chacha20-poly1305.
# Cover Poly1305 and ChaCha20 block boundaries and the input limits.
for my $case (
    [    0,     0, '5094badbbc0889305ec0fb7d155c21f5047f6d104264493cf56c5cfafba7620d'],
    [    0,     1, 'dabb790ba34574e5b6e3159a37e6a857055d5aca6e50bb2a651144e45b16bfea'],
    [    1,    15, 'b2d285dff97ed3d55d3b87ce94cbc5c8e8cc568cb5796b84ac31932ff9815fa5'],
    [   15,    16, '8e72a781a303bebd17acb80b9be08d8f0e85bbfe9072c477493058932ab295c5'],
    [   16,    17, '297c800e33d9fb1ec790d310679c7bc69a0870b24be96eb9340425b518aaacf3'],
    [   17,    63, '7b75239728595bc992c333be3fcb11eb8d55df03f6c4ac00fa5eb8c47910d846'],
    [    5,    64, 'cde628d4fb3abe4a9e4c1c7deb0e532c7188ea5bb1f8cc8abe903c33d57162b9'],
    [    5,    65, 'e73a684cfe9185bab0c9f73ede99cf4fbe1813d17b2b8383ca63448751aee07a'],
    [    5,  1985, '2f06929c474586c2ab741d11dd5b8e568906616045975d413ed12dd90f5f69b6'],
    [    5,  4097, 'a4b564dca596270432f3de0e0dccce80b809118c2a727306871b3d0aa05d0ecc'],
    [    5,  4609, '4a0c0ed6b049a8c22f32b78b1f161d90207e2dbf3fb83c67d491141fc63d24b1'],
    [    5,  8193, '0bc4bc32e134aaa8683375b81f4d3e8da84f68156ae4a2649086360a43a8706f'],
    [    5,  9217, '11a08f2246fe2d01ec8d003e08c0337d4231f27c13884a487ed1a32a9875c758'],
    [    5, 16384, '4b3cc270823760aac79d832ae83f528606e736ec7269b14cc9cfd9a30a7c11f8'],
    [    5, 16385, '1d7b54e9d656855ab7cf1f3d8dfc63f9d9a5b3fee2fd92b452b4028414babc05'],
    [65535, 16624, 'f64b54a63fc52e9e8bf6ccfd187343835aaa378e3f87cfcf8bac11a7ecb46edf'],
) {
    my ($a, $n, $expected) = $case->@*;
    my @params = (pack('C*', 0 .. 31), pack('V3', 0, $a, $n), "\xa5" x $a);
    my $input = pack 'C*', map { $_ & 255 } 0 .. $n - 1;
    my $output = Perl::Pure::TLS::ChaCha20Poly1305::seal(@params, $input);
    is sha256_hex($output), $expected, "seal with $a AAD and $n data bytes";
    ok Perl::Pure::TLS::ChaCha20Poly1305::open(@params, $output) eq $input,
        "open with $a AAD and $n data bytes";
}

for my $case (
    [0, 0, 'key'], [1, 0, 'nonce'], [2, 0, 'AAD'], [3, 0, 'ciphertext'],
    [3, 114, 'first tag byte'], [3, 129, 'last tag byte'],
) {
    my ($field, $index, $name) = $case->@*;
    my @args = ($key, $nonce, $aad, $sealed);
    vec($args[$field], $index, 8) ^= 1;
    my $returned = eval { Perl::Pure::TLS::ChaCha20Poly1305::open(@args) };
    like $@, qr/authentication failed/, "reject changed $name";
    is $returned, undef, 'no plaintext released';
}

for my $length (0, 15, 16, 129) {
    eval { Perl::Pure::TLS::ChaCha20Poly1305::open($key, $nonce, $aad, substr($sealed, 0, $length)) };
    like $@, qr/authentication failed/, "reject input truncated to $length bytes";
}

for my $args (
    [substr($key, 1), $nonce, '', ''],
    [$key . "\0", $nonce, '', ''],
    [$key, substr($nonce, 1), '', ''],
    [$key, $nonce . "\0", '', ''],
    [$key, $nonce, undef, ''],
    [$key, $nonce, '', "\x{100}"],
    [$key, $nonce, "\0" x 65536, ''],
    [$key, $nonce, '', "\0" x 16625],
) {
    eval { Perl::Pure::TLS::ChaCha20Poly1305::seal($args->@*) };
    like $@, qr/ChaCha20-Poly1305/, 'reject invalid input';
}

done_testing;
