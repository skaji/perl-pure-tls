use v5.24;
use warnings;

use Test::More;
use Digest::SHA qw(sha256 sha384);
use Perl::Standalone::TLS::Native ();
use Perl::Standalone::TLS::Native::Images ();

# Exercise the native input boundary independently of the Perl DER parser.
my $lib = Perl::Standalone::Native->load(Perl::Standalone::TLS::Native::Images::images());
my $invoke = $lib->function('pptls_transform');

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
for my $case ([11, 32, $p256, sha256('sample')], [12, 48, $p384, sha384('sample')]) {
    my ($op, $width, $fields, $digest) = @$case;
    my $name = 'P-' . (8 * $width);
    my $input = chr($op) . $fields . $digest;
    is $invoke->($input), "\x01", "$name success returns exactly one byte";
    is $invoke->(chr($op)), undef, "$name missing payload";
    is $invoke->(substr($input, 0, -1)), undef, "$name truncated digest";
    is $invoke->($input . "\0"), undef, "$name extra digest byte";
    is $invoke->(substr($input, 0, 1) . "\x06" . substr($input, 2)), undef, "$name hybrid point";
    my $bad = $input;
    substr($bad, 2, 2 * $width) = "\0" x (2 * $width);
    is $invoke->($bad), undef, "$name off-curve point";
    is $invoke->(substr($input, 0, -$width) . ("\0" x $width)), undef, "$name wrong digest";
}

done_testing;
