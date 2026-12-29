use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use HTTP::Tiny;
use lib 't/lib';
use Loopback;

plan skip_all => 'Put the HTTP::Tiny fork first in PERL5LIB' unless HTTP::Tiny->can('SSL_backend');
my $server = Loopback->start;
my $url = $server->url;
my $peer = '127.0.0.1';
my $backend = 'Perl::Standalone::TLS';

local @INC = (sub {
    die "Unexpected external SSL module" if $_[1] =~ m{\A(?:IO/Socket/SSL|Net/SSLeay)\.pm\z};
    return;
}, @INC);

my sub client (@extra) {
    return HTTP::Tiny->new(
        SSL_backend => $backend, SSL_options => { SSL_ca_file => $server->ca_file },
        proxy => undef, https_proxy => undef, http_proxy => undef,
        verify_SSL => 1, timeout => 20, @extra,
    );
}

my $http = client();
my ($ok, $why) = $http->can_ssl;
ok $ok, 'backend and CA bundle available' or diag $why;
is $http->SSL_backend, $backend, 'selected backend';
my $first = $http->get($url, {peer => $peer});
is $first->{status}, 200, 'direct GET' or BAIL_OUT($first->{content});
like $first->{content}, qr/\ATLSv1\.3 localhost \d+\n\z/, 'SNI uses URL hostname, not peer';
isa_ok $http->{handle}{tls}, $backend;
ok $http->connected, 'can keep socket alive';
my $second = $http->get($url, {peer => $peer});
is $second->{content}, $first->{content}, 'reused the same connection';
my $data = pack('C*', 0 .. 255) x 256;
my $large = $http->get($url . 'large', {peer => $peer});
is $large->{status}, 200, 'read a multi-record body';
ok $large->{content} eq $data, 'binary body matches';
my $post = $http->post($url . 'echo', {peer => $peer, content => $data});
is $post->{status}, 200, 'multi-record POST';
ok $post->{content} eq $data, 'binary echo matches';

my $redirect = $http->get($url . 'redirect', {peer => $peer});
is $redirect->{status}, 200, 'follow a local redirect';
is $redirect->{redirects}[0]{status}, 302, 'retained redirect';
my $before = $server->requests;
my $bad = $http->get($url . 'redirect-bad', {peer => $peer});
is $bad->{status}, 599, 'redirect target must authenticate';
like $bad->{content}, qr/hostname/i, 'hostname mismatch';
is $server->requests, $before + 1, 'no request to redirect target';

for my $case (qw(expired wrong-host untrusted missing-intermediate bad-signature wrong-key wrong-ec-key)) {
    my $res = $http->get($server->url($case), {peer => $peer});
    is $res->{status}, 599, "reject $case";
}
is $server->requests, $before + 1, 'no application bytes after failed authentication';

my $retry = $http->get($server->url('retry-p256'), {peer => $peer});
is $retry->{status}, 200, 'P-256 retry and ECDSA authentication via HTTP::Tiny' or diag $retry->{content};
is $retry->{headers}{'x-cipher-suite'}, $http->{handle}{tls}->cipher_suite, 'server confirms cipher suite';

my $proxy = 'http://127.0.0.1:' . $server->port('proxy');
my $tunnel = client(https_proxy => $proxy, no_proxy => []);
my $tunneled = $tunnel->get($url);
is $tunneled->{status}, 200, 'TLS after HTTP CONNECT' or diag $tunneled->{content};
like $tunneled->{content}, qr/localhost/, 'tunnel authenticates the origin';
ok $tunnel->{handle}{tls_tunnel}, 'used proxy';
ok !$tunnel->{handle}->can_reuse('http', '127.0.0.1', $server->port('proxy'), '127.0.0.1'),
    'never send proxy requests to the tunnel origin';

my $once = client(keep_alive => 0);
is $once->get($url, {peer => $peer})->{status}, 200, 'close after response';
ok !$once->connected, 'closed socket';

my $slow = client();
is $slow->get($url, {peer => $peer})->{status}, 200, 'connected before timeout change';
$slow->timeout(0.3);
my $res = $slow->get($url . 'slow', {peer => $peer});
is $res->{status}, 599, 'timeout on reused socket';
like $res->{content}, qr/Timed out/, 'timeout reached';
ok !$slow->connected, 'failed socket discarded';

local $ENV{SSL_CERT_FILE} = $server->ca_file;
ok scalar client(SSL_options => {})->can_ssl, 'CA path from environment';
ok !scalar client(SSL_options => {SSL_ca_file => '/no/such/file'})->can_ssl, 'invalid explicit CA fails';
ok !$INC{'IO/Socket/SSL.pm'} && !$INC{'Net/SSLeay.pm'}, 'no external TLS implementation';
done_testing;
