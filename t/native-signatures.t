use v5.24;
use warnings;

use Test::More;
use Digest::SHA qw(sha256 sha384);
use Perl::Standalone::TLS::Native ();
use Perl::Standalone::TLS::Native::Images ();

# Exercise the native input boundary independently of the Perl DER parser.
my $lib = Perl::Standalone::Native->load(Perl::Standalone::TLS::Native::Images::images());
my $verify = $lib->function2('pptls_ecdsa_verify');
my $rsa = $lib->function2('pptls_rsa_public');

# RFC 6979 A.2.5 and A.2.6. The native interface takes an uncompressed
# point and fixed-width r || s followed by the digest of "sample".
my $p256 = pack 'H*', join '', qw(
    04 60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6
       7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299
       efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716
       f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8
);
my $p384 = pack 'H*', join '', qw(
    04 ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64
       def8f0ea9055866064a254515480bc13
       8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1
       288b231c3ae0d4fe7344fd2533264720
       94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c
       81a648152e44acf96e36dd1e80fabe46
       99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f
       a329c145786e679e7b82c71a38628ac8
);
for my $case ([32, $p256, sha256('sample')], [48, $p384, sha384('sample')]) {
    my ($width, $fields, $digest) = @$case;
    my $name = 'P-' . (8 * $width);
    is $verify->($fields, $digest), "\x01", "$name success returns exactly one byte";
    is $verify->('', $digest), undef, "$name missing payload";
    is $verify->(substr($fields, 1), $digest), undef, "$name truncated fields";
    is $verify->($fields, substr($digest, 0, -1)), undef, "$name truncated digest";
    is $verify->($fields, $digest . "\0"), undef, "$name extra digest byte";
    is $verify->("\x06" . substr($fields, 1), $digest), undef, "$name hybrid point";
    my $bad = $fields;
    substr($bad, 1, 2 * $width) = "\0" x (2 * $width);
    is $verify->($bad, $digest), undef, "$name off-curve point";
    is $verify->($fields, "\0" x $width), undef, "$name wrong digest";
}

# The RSA operation returns a modulus-width integer before padding checks.
# With exponent 3 and input 2, the expected result is 8 for every width.
my $exp = pack 'N', 3;
my $n = "\xff" x 256;
my $sig = ("\0" x 255) . "\x02";
for my $width (255, 256, 257, 512, 513) {
    my $input = ("\0" x ($width - 1)) . "\x02";
    my $expected = $width >= 256 && $width <= 512 ? ("\0" x ($width - 1)) . "\x08" : undef;
    is $rsa->($exp . ("\xff" x $width), $input), $expected, "RSA modulus width $width";
}
my $minus_one = substr($n, 0, -1) . "\xfe";
is $rsa->(pack('N', 65537) . $n, $minus_one), $minus_one, 'accept the largest in-range RSA input';
for my $e (0, 1, 2, 0x80000001) {
    is $rsa->(pack('N', $e) . $n, $sig), undef, "reject RSA exponent $e";
}
is $rsa->('', ''), undef, 'reject missing RSA payload';
is $rsa->($exp . $n, substr($sig, 1)), undef, 'reject unequal RSA field widths';
is $rsa->($exp . "\x7f" . substr($n, 1), $sig), undef, 'reject 2047-bit RSA modulus';
is $rsa->($exp . $minus_one, $sig), undef, 'reject even RSA modulus';
is $rsa->($exp . $n, $n), undef, 'reject RSA signature equal to the modulus';

done_testing;
