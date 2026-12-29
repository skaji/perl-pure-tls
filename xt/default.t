use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use HTTP::Tiny;
use lib 't/lib';
use Loopback;

plan skip_all => 'Put the HTTP::Tiny fork first in PERL5LIB' unless HTTP::Tiny->can('SSL_backend');
plan skip_all => 'Default TLS dependencies unavailable' unless HTTP::Tiny->can_ssl;
plan skip_all => 'Default backend lacks TLS 1.3' unless eval { Net::SSLeay::TLS1_3_VERSION() };

my $server = Loopback->start;
local @INC = (sub {
    die "Unexpected opt-in TLS implementation" if $_[1] eq 'Perl/Standalone/TLS.pm';
    return;
}, @INC);
my $http = HTTP::Tiny->new(
    proxy => undef, https_proxy => undef, http_proxy => undef,
    SSL_options => { SSL_ca_file => $server->ca_file }, verify_SSL => 1,
);
my $req = {peer => '127.0.0.1'};
my $response = $http->get($server->url, $req);
is $response->{status}, 200, 'default backend GET' or diag $response->{content};
isa_ok $http->{handle}{fh}, 'IO::Socket::SSL';
is $http->get($server->url('wrong-host'), $req)->{status}, 599, 'default hostname verification';
ok !$INC{'Perl/Standalone/TLS.pm'}, 'optional backend was not loaded';
done_testing;
