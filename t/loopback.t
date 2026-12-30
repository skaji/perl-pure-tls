use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use IO::Socket::INET;
use Perl::Standalone::TLS;
use lib 't/lib';
use Loopback;

my $server = Loopback->start;

my sub socket_for ($case) {
    return IO::Socket::INET->new(
        PeerAddr => '127.0.0.1',
        PeerPort => $server->port($case),
        Proto => 'tcp',
        Timeout => 15,
    ) // die "Cannot connect to fixture: $!";
}

my sub handshake ($socket, $hostname = 'localhost') {
    return Perl::Standalone::TLS->connect(
        fh => $socket,
        hostname => $hostname,
        ca_file => $server->ca_file,
        timeout => 15,
    );
}

my $socket = socket_for('valid');
my $tls = handshake($socket);
is $tls->version, 'TLSv1.3', 'TLS 1.3 negotiated with Go';
ok $socket->blocking, 'handshake restored blocking mode';
ok $tls->reusable, 'idle after handshake';
{
    local $tls->{pid} = $$ + 1;
    eval { $tls->write('x') };
    like $@, qr/across processes/, 'reject a connection inherited across fork';
}
{
    local $tls->{tid} = -1;
    eval { $tls->write('x') };
    like $@, qr/threads/, 'reject a cloned connection';
}

my $request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
is $tls->write($request), length($request), 'write a request';
my $response = $tls->read(1);
ok !$tls->reusable, 'not reusable with unread plaintext';
is $response, 'H', 'read respects a one-byte limit';
cmp_ok $tls->pending, '>', 0, 'more authenticated plaintext is buffered';
while ($response !~ /\r\n\r\n[^\r\n]*\n\z/) {
    my $chunk = $tls->read(37);
    die "Incomplete HTTP response" unless length $chunk;
    $response .= $chunk;
}
like $response, qr{\AHTTP/1\.1 200 OK\r\n}, 'server accepted HTTP/1.1';
like $response, qr{\r\nX-ALPN: http/1\.1\r\n}i, 'server negotiated HTTP/1.1 via ALPN';
like $response, qr/\r\n\r\nTLSv1\.3 localhost [0-9]+\n\z/, 'server observed localhost SNI';
is $tls->pending, 0, 'buffer drained';
ok !$tls->eof, 'draining the buffer does not close the connection';

# The server flushes each 4096-byte block and then closes the connection.
$request = "GET /large HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
is $tls->write($request), length($request), 'second request on the same connection';
$response = '';
while (1) {
    my $chunk = $tls->read(997);
    last unless length $chunk;
    die "read exceeded the requested limit" if length($chunk) > 997;
    $response .= $chunk;
}
my ($headers, $body) = split /\r\n\r\n/, $response, 2;
like $headers, qr{\AHTTP/1\.1 200 OK\r\n}, 'received a second HTTP response';
is length($body), 65536, 'read through close_notify';
ok $body eq pack('C*', 0 .. 255) x 256, 'binary response across multiple TLS records';
ok $tls->eof, 'EOF after close_notify';
is $tls->read(1), '', 'EOF remains observable';
ok $socket->blocking, 'reads and writes restored blocking mode';
is $server->requests, 2, 'server handled both requests';
close $socket;

my %failure = (
    'wrong-host' => qr/hostname/i,
    'expired' => qr/expired/i,
    'untrusted' => qr/trust|signature/i,
    'missing-intermediate' => qr/intermediate|issuer|trust/i,
    'bad-signature' => qr/signature/i,
    'wrong-key' => qr/BadSignature/i,
    'wrong-ec-key' => qr/BadSignature/i,
    'tls12' => qr/ProtocolVersion/i,
    'other-alpn' => qr/NoApplicationProtocol/i,
    'ip' => qr/hostname/i,
);
for my $case (sort keys %failure) {
    my $socket = socket_for($case);
    my $client = eval { handshake($socket) };
    my $error = $@;
    ok !$client, "reject $case during handshake";
    like $error, $failure{$case}, "handshake error for $case";
    ok $socket->blocking, "restore blocking mode after $case failure";
    close $socket;
}
{
    my $socket = socket_for('ip');
    eval { handshake($socket, '127.0.0.2') };
    like $@, qr/hostname/i, 'reject an unlisted IP address';
    close $socket;
}
is $server->requests, 2, 'no HTTP requests reached an unauthenticated server';

for my $host ('127.0.0.1', '[::1]') {
    my $socket = socket_for('ip');
    my $client = handshake($socket, $host);
    $client->write("GET /ip HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n");
    my $response = '';
    while (length(my $chunk = $client->read(4096))) {
        $response .= $chunk;
    }
    like $response, qr{\AHTTP/1\.1 200 OK\r\n}, "verified $host without sending SNI";
    close $socket;
}

# Go does not expose a TLS 1.3 server cipher list. Restrict the offer in
# this test only, then check the negotiated suite at both endpoints.
for my $case (
    ['ecdsa-p256', 0x1301, 'TLS_AES_128_GCM_SHA256'],
    ['ecdsa-p384', 0x1303, 'TLS_CHACHA20_POLY1305_SHA256'],
    ['retry-p256', 0x1302, 'TLS_AES_256_GCM_SHA384', 23],
    ['retry-p384', 0x1301, 'TLS_AES_128_GCM_SHA256', 24],
    ['pss-sha512', 0x1303, 'TLS_CHACHA20_POLY1305_SHA256'],
    ['optional-cert', 0x1302, 'TLS_AES_256_GCM_SHA384'],
) {
    my ($name, $id, $expected, $group) = $case->@*;
    no warnings 'redefine';
    local *Perl::Standalone::TLS::Client::_only_suite = sub () { return $id };
    my $socket = socket_for($name);
    my $client = handshake($socket);
    is $client->cipher_suite, $expected, "$name negotiated $expected";
    is $client->{client}{group}, $group // 29, "$name selected the expected group";
    $client->write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    my $response = '';
    while (length(my $chunk = $client->read(4096))) {
        $response .= $chunk;
    }
    like $response, qr{\AHTTP/1\.1 200 OK\r\n}, "$name completed a verified request";
    like $response, qr/\r\nX-Cipher-Suite: \Q$expected\E\r\n/i, "$name server used $expected";
    close $socket;
}

my $nonblocking = socket_for('valid');
$nonblocking->blocking(0);
my $truncated = handshake($nonblocking);
$truncated->write("GET /truncate HTTP/1.1\r\nHost: localhost\r\n\r\n");
eval { $truncated->read(1) };
like $@, qr/close_notify/, 'distinguish abrupt TCP EOF from clean TLS closure';
ok !$nonblocking->blocking, 'preserve caller-selected nonblocking mode on error';
ok !eval { $truncated->write('x'); 1 }, 'cannot reuse a failed connection';
close $nonblocking;

my $closing = socket_for('valid');
my $client = handshake($closing);
ok $client->shutdown, 'client initiates shutdown';
ok $client->shutdown, 'repeated shutdown is harmless';
is $client->read(1), '', 'can still receive the peer close_notify';
ok defined(fileno $closing), 'caller retains the underlying socket';
close $closing;

# Exercise the real adapter across splits inside record headers and payloads.
# Keep the first three bytes of a record out of the connection pool.
{
    my $socket = socket_for('valid');
    my $read = \&Perl::Standalone::TLS::_read_chunk;
    no warnings 'redefine';
    local *Perl::Standalone::TLS::_read_chunk = sub ($self) { $read->($self, 13) };
    my $tls = handshake($socket);
    $tls->write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    $read->($tls, 3) or die "Expected response bytes";
    ok !$tls->reusable, 'never pool a partial record header';
    my $response = '';
    while (length(my $chunk = $tls->read(97))) {
        $response .= $chunk;
    }
    like $response, qr{\AHTTP/1\.1 200 OK\r\n}, 'fragmented TLS handshake and application response';
    ok $tls->eof, 'fragmented close_notify';
    close $socket;
}

done_testing;
