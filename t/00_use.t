use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Standalone::TLS;

ok !exists $INC{'Math/BigInt.pm'}, 'loading TLS does not require Math::BigInt';
can_ok 'Perl::Standalone::TLS', qw(connect ca_file version cipher_suite read write pending eof shutdown reusable timeout);
ok !$INC{'IO/Socket/SSL.pm'} && !$INC{'Net/SSLeay.pm'}, 'load without an external TLS library';
{
    local $ENV{SSL_CERT_FILE} = 't/data/rfc8448.txt';
    is(Perl::Standalone::TLS->ca_file, 't/data/rfc8448.txt', 'configured bundle path');
    is(Perl::Standalone::TLS->ca_file('t/00_use.t'), 't/00_use.t', 'explicit path takes priority');
    ok !eval { Perl::Standalone::TLS->ca_file('t'); 1 }, 'reject non-file';
    local $ENV{SSL_CERT_FILE} = 'no-such-bundle';
    ok !eval { Perl::Standalone::TLS->ca_file; 1 }, 'no fallback on bad configured path';
}
ok !scalar(grep { m{^Perl/Standalone/TLS/Native/Images/} } keys %INC), 'CA lookup does not load the TLS images';
ok !scalar(grep { m{^Perl/Standalone/Native/Bridge/} } keys %INC), 'CA lookup does not load the bridge images';
done_testing;
