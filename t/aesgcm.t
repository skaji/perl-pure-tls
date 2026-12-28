use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Digest::SHA qw(sha256_hex);
use Perl::Pure::TLS::AESGCM ();

my sub bytes (@hex) { return pack 'H*', join '', @hex }

# NIST SP 800-38A, F.1.1 and F.1.5, ECB-AES128 and ECB-AES256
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
my $aes256_key = bytes(qw(603deb1015ca71be2b73aef0857d7781 1f352c073b6108d72d9810a30914dff4));
my $encrypted256 = bytes(qw(
    f3eed1bdb5d2a03c064b5a7e3db181f8
    591ccb10d410ed26dc5ba74a31362870
    b6ed21b99ca6f4f9f153e7b1beafed1d
    23304b7a39f9f3ff067d8d8f9e24ecc7
));
for my $case ([$aes_key, $encrypted], [$aes256_key, $encrypted256]) {
    my ($key, $expected) = $case->@*;
    my $bits = 8 * length($key);
    for my $count (1 .. 4) {
        my $actual = Perl::Pure::TLS::AESGCM::encrypt_blocks($key, substr($blocks, 0, 16 * $count));
        is unpack('H*', $actual), unpack('H*', substr($expected, 0, 16 * $count)),
            "AES-$bits encrypts $count blocks";
    }
}

# NIST AES_GCM.pdf, GCM-AES128 and GCM-AES256 examples 1-5. The AAD
# matches F.1.1 above. Example 5 has two partial final blocks.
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
my $ciphertext256 = bytes(qw(
    522dc1f099567d07f47f37a32a84427d
    643a8cdcbfe5c0c97598a2bd2555d1aa
    8cb08e48590dbb3da7b08b1056828838
    c5f61e6393ba7a0abcc9f662898015ad
));

for my $example (
    [ 0,  0, '3247184b3c4f69a44dbcd22887bbb418', 'fd2caa16a5832e76aa132c1453eeda7e'],
    [ 0, 64, '4d5c2af327cd64a62cf35abd2ba6fab4', 'b094dac5d93471bdec1a502270e3cc6c'],
    [64,  0, '5f91d77123ef5eb9997913849b8dc1e9', 'de34b6dcd4cee2fdbec3cea01af1ee44'],
    [64, 64, '64c0232904af398a5b67c10b53a5024d', 'c06d76f31930fef37acae23ed465ae62'],
    [20, 60, 'f07c2528eea2fca1211f905e1b6a881b', 'e097195f4532da895fb917a5a55c6aa0'],
) {
    my ($a, $p, $tag128, $tag256) = $example->@*;
    my $aad = substr($encrypted, 0, $a);
    my $plain = substr($plaintext, 0, $p);
    for my $case ([$key, $ciphertext, $tag128], [$key x 2, $ciphertext256, $tag256]) {
        my ($k, $ct, $tag) = $case->@*;
        my $bits = 8 * length($k);
        my $sealed = substr($ct, 0, $p) . bytes($tag);
        my $result = Perl::Pure::TLS::AESGCM::seal($k, $iv, $aad, $plain);
        is unpack('H*', $result), unpack('H*', $sealed), "AES-$bits seal with $a AAD and $p data bytes";
        my $opened = Perl::Pure::TLS::AESGCM::open($k, $iv, $aad, $sealed);
        is unpack('H*', $opened), unpack('H*', $plain), "AES-$bits open with $a AAD and $p data bytes";
    }
}

# Digest of the full-size record (ciphertext and tag) from Node's AES-256-GCM.
my $full = substr(pack('C*', 0 .. 255) x 65, 0, 16385);
my @params = (pack('C*', 0 .. 31), pack('V3', 0, 5, 16385), "\xa5" x 5);
my $output = Perl::Pure::TLS::AESGCM::seal(@params, $full);
is sha256_hex($output), 'b24d3e36c1e2df44804e7e0f549366345f9d87fd02c28714d526527986cbf3bb',
    'AES-256 seal at the TLSInnerPlaintext limit';
ok Perl::Pure::TLS::AESGCM::open(@params, $output) eq $full, 'AES-256 open at the limit';
vec($params[0], 31, 8) ^= 1;
eval { Perl::Pure::TLS::AESGCM::open(@params, $output) };
like $@, qr/authentication failed/, 'reject a change in the second half of an AES-256 key';

my $sealed = $ciphertext . bytes('64c0232904af398a5b67c10b53a5024d');
for my $case (
    [0, 0, 'key'], [1, 0, 'nonce'], [2, 0, 'AAD'], [3, 0, 'ciphertext'],
    [3, 64, 'first tag byte'], [3, 79, 'last tag byte'],
) {
    my ($field, $index, $name) = $case->@*;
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
    ["\0" x 24, $iv, '', ''],
    ["\0" x 31, $iv, '', ''],
    ["\0" x 33, $iv, '', ''],
    [$key, $iv . "\0", '', ''],
    [$key, $iv, undef, ''],
    [$key, $iv, '', "\x{100}"],
    [$key, $iv, "\0" x 65536, ''],
    [$key, $iv, '', "\0" x 16625],
) {
    eval { Perl::Pure::TLS::AESGCM::seal($args->@*) };
    like $@, qr/AES-/, 'reject invalid input';
}

for my $bad ('', 'x' x 15, 'x' x 17, "\x{100}" x 16) {
    eval { Perl::Pure::TLS::AESGCM::encrypt_blocks($aes256_key, $bad) };
    like $@, qr/complete blocks/, 'reject malformed AES block input';
}

done_testing;
