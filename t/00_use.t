use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Pure::TLS;

can_ok 'Perl::Pure::TLS', qw(connect ca_file version cipher_suite read write pending eof shutdown reusable timeout);
ok !$INC{'IO/Socket/SSL.pm'} && !$INC{'Net/SSLeay.pm'}, 'load without an external TLS library';
{
    local $ENV{SSL_CERT_FILE} = 't/data/rfc8448.txt';
    is(Perl::Pure::TLS->ca_file, 't/data/rfc8448.txt', 'configured bundle path');
    is(Perl::Pure::TLS->ca_file('t/00_use.t'), 't/00_use.t', 'explicit path takes priority');
    ok !eval { Perl::Pure::TLS->ca_file('t'); 1 }, 'reject non-file';
    local $ENV{SSL_CERT_FILE} = 'no-such-bundle';
    ok !eval { Perl::Pure::TLS->ca_file; 1 }, 'no fallback on bad configured path';
}
done_testing;
