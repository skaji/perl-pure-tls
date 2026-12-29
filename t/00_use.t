use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Pure::TLS;

can_ok 'Perl::Pure::TLS', qw(connect ca_file version cipher_suite read write pending eof shutdown reusable timeout);
ok !$INC{'IO/Socket/SSL.pm'} && !$INC{'Net/SSLeay.pm'}, 'load without an external TLS library';
ok !exists $INC{'Perl/Pure/TLS/Native/Crypto.pm'}, 'loading TLS leaves native initialization until first use';
{
    local $ENV{SSL_CERT_FILE} = 't/data/rfc8448.txt';
    is(Perl::Pure::TLS->ca_file, 't/data/rfc8448.txt', 'configured bundle path');
    is(Perl::Pure::TLS->ca_file('t/00_use.t'), 't/00_use.t', 'explicit path takes priority');
    ok !eval { Perl::Pure::TLS->ca_file('t'); 1 }, 'reject non-file';
    local $ENV{SSL_CERT_FILE} = 'no-such-bundle';
    ok !eval { Perl::Pure::TLS->ca_file; 1 }, 'no fallback on bad configured path';
}
Perl::Pure::TLS::Native->disable;
ok !Perl::Pure::TLS::Native::for_connection(), 'disable before the first connection selects Perl';
ok !exists $INC{'Perl/Pure/TLS/Native/Crypto.pm'}, 'disable skips the loader';
ok !exists $INC{'Perl/Pure/TLS/Native/Images.pm'}, 'disable skips the images';
ok !exists $INC{'Perl/Pure/Native.pm'}, 'disable skips the optional dependency';
done_testing;
