use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Math::BigInt;
use Perl::Standalone::TLS::EC ();

my sub bytes (@hex) { return pack 'H*', join '', @hex }
my $public = \&Perl::Standalone::TLS::EC::public_key;
my $verify = \&Perl::Standalone::TLS::EC::verify;
my $shared = \&Perl::Standalone::TLS::EC::shared_secret;

# RFC 5903 section 8.1. Prefix the fixed-width coordinates with 04 for TLS.
my $initiator = bytes('c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433');
my $responder = bytes('c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53');
my $i_pub = bytes(qw(
    04 dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180
       5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3
));
my $r_pub = bytes(qw(
    04 d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63
       56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab
));
my $expected = 'd6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de';
my $order = bytes('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
{
    no warnings 'redefine';
    my @samples = ("\0" x 32, $order, "\xff" x 32, $initiator);
    local *Perl::Standalone::TLS::Random::bytes = sub ($n) {
        die "Expected 32 bytes" unless $n == 32;
        return shift @samples;
    };
    my ($secret, $point) = Perl::Standalone::TLS::EC::generate();
    is $secret, $initiator, 'resample zero and out-of-range scalars';
    is unpack('H*', $point), unpack('H*', $i_pub), 'initiator public key';
}
{
    no warnings 'redefine';
    local *Perl::Standalone::TLS::Random::bytes = sub { die "No random source" };
    eval { Perl::Standalone::TLS::EC::generate() };
    like $@, qr/No random source/, 'propagate entropy failure';
}
{
    no warnings 'redefine';
    local *Perl::Standalone::TLS::Random::bytes = sub { return "\0" x 32 };
    eval { Perl::Standalone::TLS::EC::generate() };
    like $@, qr/Cannot generate/, 'bound rejection sampling';
}
is unpack('H*', $shared->($initiator, $r_pub)), $expected, 'initiator shared secret';
is unpack('H*', $shared->($responder, $i_pub)), $expected, 'responder shared secret';

# Check both native operations independently of the Perl input checks.
{
    my $invoke = Perl::Standalone::TLS::Native->instance->{invoke};
    is $invoke->("\x0e" . $initiator), $i_pub, 'native uncompressed public key';
    is $invoke->("\x0f" . $initiator . $r_pub), bytes($expected), 'native shared X coordinate';
    for my $invalid ("\0" x 32, $order, "\xff" x 32, "\x01" x 31, "\x01" x 33) {
        is $invoke->("\x0e" . $invalid), undef, 'native public key rejects invalid scalar';
        is $invoke->("\x0f" . $invalid . $r_pub), undef, 'native ECDH rejects invalid scalar';
    }
    for my $invalid (substr($r_pub, 0, -1), $r_pub . "\0", "\x06" . substr($r_pub, 1),
            "\x04" . ("\0" x 64)) {
        is $invoke->("\x0f" . $initiator . $invalid), undef, 'native ECDH rejects invalid point';
    }
    my $one = ("\0" x 31) . "\x01";
    my $last = substr($order, 0, -1) . "\x50";
    for my $scalar ($one, $last) {
        is $invoke->("\x0f" . $scalar . $r_pub), substr($r_pub, 1, 32),
            'first and last valid scalars preserve the X coordinate';
    }
}

# Go crypto/ecdh P256, private scalars 119 and 7. The field element must
# be padded to exactly 32 bytes when used as key schedule input.
my $seven = bytes(qw(
    04 8e533b6fa0bf7b4625bb30667c01fb607ef9f8b8a80fef5b300628703187b2a3
       73eb1dbde03318366d069f83a6f5900053c73633cb041b21c55e1a86c1f400b4
));
is unpack('H*', $shared->(("\0" x 31) . "\x77", $seven)),
    '00f909ebbc5335e5e9dfea6672f753e90db9e56dd1f0c6cae42c928710b141a2',
    'preserve leading zero in shared secret';

for my $invalid (undef, [], '', "\0" x 32, $order, "\xff" x 32,
        "\x01" x 31, "\x01" x 33, "\x{100}" x 32) {
    ok !eval { $shared->($invalid, $i_pub); 1 }, 'reject invalid P-256 scalar';
}
my $prime = bytes('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
for my $invalid (
    undef, [], '', "\0", "\x04" . ("\0" x 64), "\x{100}" x 65,
    "\x02" . substr($i_pub, 1, 32), "\x06" . substr($i_pub, 1),
    "\x04" . $prime . substr($i_pub, 33), substr($i_pub, 0, 33) . $prime,
    substr($i_pub, 0, -1), $i_pub . "\0", substr($i_pub, 0, -1) . "\0",
) {
    ok !eval { $shared->($initiator, $invalid); 1 }, 'reject invalid peer point before ECDHE';
}
ok !eval { $public->('other', $i_pub); 1 }, 'reject unsupported curve';
ok !eval { $public->('p384', $i_pub); 1 }, 'reject point of wrong size';

# RFC 6979 A.2.5 and A.2.6. Encode the published (r, s) pairs as
# ECDSA-Sig-Value, including the required sign octets.
my $p256 = $public->('p256', bytes(qw(
    04 60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6
       7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299
)));
my $p384 = $public->('p384', bytes(qw(
    04 ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64
       def8f0ea9055866064a254515480bc13
       8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1
       288b231c3ae0d4fe7344fd2533264720
)));
my $signature = bytes(qw(
    3046
    022100 efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716
    022100 f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8
));
{
    local $Math::BigInt::accuracy = 3;
    ok $verify->($p256, 'sha256', 'sample', $signature),
        'P-256 with SHA-256 ignores caller BigInt rounding';
    is +Math::BigInt->accuracy(), 3, 'preserve caller BigInt setting';
}
ok $verify->($p256, 'sha384', 'sample', bytes(qw(
    3044
    0220 0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef7719
    0220 4861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954
))), 'P-256 with a longer hash';
ok $verify->($p384, 'sha256', 'sample', bytes(qw(
    3065
    0230   21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33
           bde1e888e63355d92fa2b3c36d8fb2cd
    023100 f3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feeb
           efdc63eccd1ac42ec0cb8668a4fa0ab0
))), 'P-384 with a shorter hash';
ok $verify->($p384, 'sha384', 'sample', bytes(qw(
    3066
    023100 94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c
           81a648152e44acf96e36dd1e80fabe46
    023100 99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f
           a329c145786e679e7b82c71a38628ac8
))), 'P-384 with SHA-384';

for my $case (
    ['wrong message', $p256, 'sha256', "sample\0", $signature],
    ['wrong key', $public->('p256', $i_pub), 'sha256', 'sample', $signature],
    ['wrong hash', $p256, 'sha384', 'sample', $signature],
    ['unsupported hash', $p256, 'sha1', 'sample', $signature],
    ['invalid key', {}, 'sha256', 'sample', $signature],
    ['changed signature', $p256, 'sha256', 'sample', substr($signature, 0, -1) . "\xa9"],
) {
    my ($name, @args) = $case->@*;
    ok !eval { $verify->(@args); 1 }, "reject $name";
}

for my $case (
    [bytes('3006020100020101'), 'r = 0'],
    [bytes('3006020101020100'), 's = 0'],
    [bytes('3026022100') . $order . bytes('020101'), 'r = order'],
    [bytes('3026020101022100') . $order, 's = order'],
    [bytes('3006020180020101'), 'negative r'],
    [bytes('300702020001020101'), 'unnecessary leading zero'],
    [bytes('308106020101020101'), 'non-canonical length'],
    [bytes('3009020101020101020101'), 'extra integer'],
    [bytes('300602010102010100'), 'trailing garbage'],
    [substr($signature, 0, -1), 'truncated signature'],
    [$signature . "\0", 'oversized signature'],
) {
    my ($invalid, $name) = $case->@*;
    eval { $verify->($p256, 'sha256', 'sample', $invalid) };
    like $@, qr/DER|out of range|Oversized/, "reject $name during decoding";
}

done_testing;
