use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Standalone::TLS;
use Perl::Standalone::TLS::Random ();

my $bytes = \&Perl::Standalone::TLS::Random::bytes;
is $bytes->(0), '', 'empty input';
for my $invalid (undef, '1.5', -1, 65537) {
    ok !eval { $bytes->($invalid); 1 }, 'reject invalid count';
}

SKIP: {
    skip 'No system random source', 5 unless $^O eq 'MSWin32' || -r '/dev/urandom';
    my $a = $bytes->(64);
    my $b = $bytes->(64);
    is length($a), 64, 'complete handshake input';
    is length($b), 64, 'second handshake input';
    ok !utf8::is_utf8($a), 'raw bytes';
    ok $a ne "\0" x 64, 'output buffer was filled';
    ok $a ne $b, 'fresh input for each connection';
}

if ($^O eq 'MSWin32') {
    ok $INC{'Win32/API.pm'}, 'uses Win32::API';
    local $ENV{SSL_CERT_FILE};
    delete $ENV{SSL_CERT_FILE};
    my $ca = Perl::Standalone::TLS->ca_file;
    is $ca, Mozilla::CA::SSL_ca_file(), 'Mozilla trust bundle by default';
    ok -s $ca, 'nonempty CA bundle';

    # A failed CNG call must never return the zero-filled output buffer.
    {
        no warnings 'redefine';
        local *Win32::API::new = sub { return bless {}, 'FailedRNG' };
        sub FailedRNG::Call { return 0xc000000d }
        eval { $bytes->(64) };
        like $@, qr/BCryptGenRandom failed/, 'reject unsuccessful NTSTATUS';
    }
    {
        no warnings 'redefine';
        local *Win32::API::new = sub { return undef };
        eval { $bytes->(64) };
        like $@, qr/Cannot load BCryptGenRandom/, 'fail closed if CNG is unavailable';
    }
} else {
    ok !$INC{'Win32/API.pm'}, 'no Windows runtime dependency';
    ok !$INC{'Mozilla/CA.pm'}, 'no Mozilla::CA runtime dependency';
}
done_testing;
