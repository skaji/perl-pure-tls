use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Digest::SHA qw(sha256_hex);
use Perl::Pure::TLS::HKDF;

# RFC 5869 Appendix A.1-A.3. Feed the published PRK directly to Expand
# so an Extract bug cannot change the inputs to the second set of tests.
my @cases = (
    {
        ikm  => "\x0b" x 22,
        salt => pack('C*', 0x00 .. 0x0c),
        info => pack('C*', 0xf0 .. 0xf9),
        len  => 42,
        prk  => '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5',
        okm  => '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
              . '34007208d5b887185865',
    },
    {
        ikm  => pack('C*', 0x00 .. 0x4f),
        salt => pack('C*', 0x60 .. 0xaf),
        info => pack('C*', 0xb0 .. 0xff),
        len  => 82,
        prk  => '06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244',
        okm  => 'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c'
              . '59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71'
              . 'cc30c58179ec3e87c14c01d5c1f3434f1d87',
    },
    {
        ikm  => "\x0b" x 22,
        salt => '',
        info => '',
        len  => 42,
        prk  => '19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04',
        okm  => '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d'
              . '9d201395faa4b61a96c8',
    },
);

for my $i (0 .. $#cases) {
    my $c = $cases[$i];
    my $name = 'RFC 5869 A.' . ($i + 1);
    my $prk = Perl::Pure::TLS::HKDF::extract($c->{salt}, $c->{ikm});
    is unpack('H*', $prk), $c->{prk}, "$name Extract";
    my $okm = Perl::Pure::TLS::HKDF::expand(pack('H*', $c->{prk}), $c->{info}, $c->{len});
    is unpack('H*', $okm), $c->{okm}, "$name Expand";
}

my $prk = pack 'H*', $cases[0]{prk};
my $info = $cases[0]{info};
for my $n (0, 1, 31, 32, 33) {
    my $out = Perl::Pure::TLS::HKDF::expand($prk, $info, $n);
    is unpack('H*', $out), substr($cases[0]{okm}, 0, $n * 2), "first $n octets";
}

# Independently computed with OpenSSL HKDF EXPAND_ONLY using A.1 PRK and info.
my $max = Perl::Pure::TLS::HKDF::expand($prk, $info, 255 * 32);
is length($max), 8160, 'maximum output length';
is sha256_hex($max), '06ce7419405a88a66ba5c9795579cb05130c85101924d187552a0f7f57deb091',
    'single-octet block counter up to 255';

for my $bad (-1, 1.5, 8161, "1\n") {
    ok !eval { Perl::Pure::TLS::HKDF::expand($prk, $info, $bad); 1 }, 'reject invalid length';
}
ok !eval { Perl::Pure::TLS::HKDF::expand('a' x 31, '', 1); 1 }, 'reject short PRK';
ok !eval { Perl::Pure::TLS::HKDF::extract(undef, ''); 1 }, 'reject undefined salt';
ok !eval { Perl::Pure::TLS::HKDF::extract('', "\x{100}"); 1 }, 'reject wide IKM';
ok !eval { Perl::Pure::TLS::HKDF::expand($prk, "\x{100}", 1); 1 }, 'reject wide info';

done_testing;
