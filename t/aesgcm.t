use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Pure::TLS::AESGCM ();

my sub bytes (@hex) { return pack 'H*', join '', @hex }

# NIST SP 800-38A, F.1.1, ECB-AES128.Encrypt
my $blocks = bytes(qw(
    6bc1bee22e409f96e93d7e117393172a
    ae2d8a571e03ac9c9eb76fac45af8e51
    30c81c46a35ce411e5fbc1191a0a52ef
    f69f2445df4f9b17ad2b417be66c3710
));
my $encrypted = bytes(qw(
    3ad77bb40d7a3660a89ecaf32466ef97
    f5d3d58503b9699de785895a96fdbaaf
    43b1cd7f598ece23881b00e3ed030688
    7b0c785e27e8ad3f8223207104725dd4
));
my $aes_key = bytes('2b7e151628aed2a6abf7158809cf4f3c');
for my $count (1 .. 4) {
    my $actual = Perl::Pure::TLS::AESGCM::encrypt_blocks($aes_key, substr($blocks, 0, 16 * $count));
    is unpack('H*', $actual), unpack('H*', substr($encrypted, 0, 16 * $count)),
        "AES-128 encrypts $count blocks";
}

# NIST AES_GCM.pdf, GCM-AES128 examples 1-5. The AAD matches the
# four AES outputs above. Example 5 has two partial final blocks.
my $key = bytes('feffe9928665731c6d6a8f9467308308');
my $iv = bytes('cafebabefacedbaddecaf888');
my $plaintext = bytes(qw(
    d9313225f88406e5a55909c5aff5269a
    86a7a9531534f7da2e4c303d8a318a72
    1c3c0c95956809532fcf0e2449a6b525
    b16aedf5aa0de657ba637b391aafd255
));
my $ciphertext = bytes(qw(
    42831ec2217774244b7221b784d0d49c
    e3aa212f2c02a4e035c17e2329aca12e
    21d514b25466931c7d8f6a5aac84aa05
    1ba30b396a0aac973d58e091473f5985
));

for my $example (
    [ 0,  0, '3247184b3c4f69a44dbcd22887bbb418'],
    [ 0, 64, '4d5c2af327cd64a62cf35abd2ba6fab4'],
    [64,  0, '5f91d77123ef5eb9997913849b8dc1e9'],
    [64, 64, '64c0232904af398a5b67c10b53a5024d'],
    [20, 60, 'f07c2528eea2fca1211f905e1b6a881b'],
) {
    my ($a, $p, $tag) = @$example;
    my $aad = substr($encrypted, 0, $a);
    my $plain = substr($plaintext, 0, $p);
    my $sealed = substr($ciphertext, 0, $p) . bytes($tag);
    my $result = Perl::Pure::TLS::AESGCM::seal($key, $iv, $aad, $plain);
    is unpack('H*', $result), unpack('H*', $sealed), "seal with $a AAD bytes and $p data bytes";
    my $opened = Perl::Pure::TLS::AESGCM::open($key, $iv, $aad, $sealed);
    is unpack('H*', $opened), unpack('H*', $plain), "open with $a AAD bytes and $p data bytes";
}

my $sealed = $ciphertext . bytes('64c0232904af398a5b67c10b53a5024d');
for my $case (
    [0, 0, 'key'], [1, 0, 'nonce'], [2, 0, 'AAD'], [3, 0, 'ciphertext'],
    [3, 64, 'first tag byte'], [3, 79, 'last tag byte'],
) {
    my ($field, $index, $name) = @$case;
    my @args = ($key, $iv, $encrypted, $sealed);
    vec($args[$field], $index, 8) ^= 1;
    my $returned = eval { Perl::Pure::TLS::AESGCM::open(@args) };
    like $@, qr/authentication failed/, "reject changed $name";
    is $returned, undef, 'no plaintext released';
}

for my $length (0, 15, 79) {
    eval { Perl::Pure::TLS::AESGCM::open($key, $iv, $encrypted, substr($sealed, 0, $length)) };
    like $@, qr/authentication failed/, "reject input truncated to $length bytes";
}

for my $args (
    [substr($key, 1), $iv, '', ''],
    [$key, $iv . "\0", '', ''],
    [$key, $iv, undef, ''],
    [$key, $iv, '', "\x{100}"],
    [$key, $iv, "\0" x 65536, ''],
    [$key, $iv, '', "\0" x 16625],
) {
    eval { Perl::Pure::TLS::AESGCM::seal(@$args) };
    like $@, qr/AES-/, 'reject invalid input';
}

done_testing;
