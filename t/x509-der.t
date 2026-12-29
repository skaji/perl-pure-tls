use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Standalone::TLS::DER;
use Perl::Standalone::TLS::PKIX;

my sub der ($hex) {
    return Perl::Standalone::TLS::DER->new(pack('H*', $hex));
}

my $reader = der('3003020107020109');
my $child = $reader->sequence;
is $child->number, 7, 'read a nested INTEGER';
ok !$child->more, 'end of child value';
ok !eval { $child->number; 1 }, 'child cannot consume a sibling';
is $reader->number, 9, 'parent retains the sibling';
ok !$reader->more, 'end of parent value';
is der('020100')->number, 0, 'zero';
is der('02020080')->number, 128, 'necessary sign padding';
is der('021400' . ('ff' x 19))->unsigned(20), "\xff" x 19, '20-byte serial with sign padding';
eval { der('021500' . ('ff' x 20))->unsigned(20) };
like $@, qr/Oversized DER integer/, 'serial limit includes the positive sign octet';
is der('0603551d11')->oid, '551d11', 'OID identifier bytes';
ok der('0101ff')->flag, 'canonical true';
is der('0303000102')->octets, "\1\2", 'byte-aligned bit string';
is der('048180' . ('aa' x 128))->take(4), "\xaa" x 128, 'long length at 128 bytes';
is der('04820100' . ('bb' x 256))->take(4), "\xbb" x 256, 'two-byte length';

for my $case (
    ['sequence', '30', 'truncated header'],
    ['sequence', '3100', 'wrong tag'],
    ['sequence', '30800000', 'indefinite length'],
    ['sequence', '30810100', 'non-minimal long length'],
    ['sequence', '30820080' . ('00' x 128), 'zero-padded length'],
    ['sequence', '308201', 'truncated length'],
    ['sequence', '3084ffffffff', 'oversized length'],
    ['sequence', '30030201', 'truncated value'],
    ['number', '0200', 'empty integer'],
    ['number', '020180', 'negative integer'],
    ['number', '02020001', 'redundant integer sign padding'],
    ['number', '02050100000000', 'oversized small integer'],
    ['oid', '0600', 'empty OID'],
    ['oid', '06025581', 'unterminated OID component'],
    ['oid', '0603558001', 'non-minimal OID component'],
    ['flag', '010100', 'explicit default boolean'],
    ['flag', '010101', 'non-DER true'],
    ['octets', '030100', 'empty bit string'],
    ['octets', '03020180', 'unaligned bit string'],
    ['end', '0500', 'trailing data'],
) {
    my ($method, $hex, $reason) = $case->@*;
    eval { der($hex)->$method() };
    like $@, qr/DER/, "reject $reason";
}

for my $case (
    ['a000', 'empty subtree list'],
    ['a0053003810161', 'unsupported constraint type'],
    ['a0083006820161800101', 'nonzero minimum'],
    ['a0083006820161810101', 'maximum'],
    ['a00c300a8708c0000200ff00ff00', 'noncontiguous subnet mask'],
    ['a0053003820161a0053003820162', 'duplicate permitted set'],
) {
    my ($hex, $reason) = $case->@*;
    ok !eval { Perl::Standalone::TLS::PKIX::name_constraints(der($hex)); 1 }, "reject $reason";
}

done_testing;
