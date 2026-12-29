use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Digest::SHA ();
use Perl::Standalone::TLS::Client;
use Perl::Standalone::TLS::CipherSuite qw(cipher_suite);
use Perl::Standalone::TLS::Wire qw(message client_hello server_hello check_extensions
                            certificate_request certificates signature);
use lib 't/lib';
use Trace;

my %v = Trace::load();
my $class = 'Perl::Standalone::TLS::Record';

my sub raw ($type, $payload) {
    return pack('C n n/a*', $type, 0x0303, $payload);
}

my sub rejected ($code, $pattern, $name) {
    local $@;
    eval { $code->() };
    like $@, $pattern, $name;
}

my sub state ($name, %options) {
    return bless {
        state => $name, idle => 0, wire => '', fragment => '',
        plaintext => '', outgoing => '', sent_sni => 1,
        group => 29,
        %options,
    }, 'Perl::Standalone::TLS::Client';
}

my $hello = client_hello('r' x 32, 'p' x 32, 'example.org');
is ord($hello), 1, 'ClientHello';
like $hello, qr/example\.org/, 'includes SNI';
like $hello, qr{http/1\.1}, 'offers HTTP/1.1';
my $sh = substr($v{sh}, 4);
is server_hello($sh)->{peer}, $v{peer}, 'server key from ServerHello';
for my $n (0 .. length($sh) - 1) {
    ok !eval { server_hello(substr($sh, 0, $n)); 1 }, "truncated ServerHello at $n";
}
for my $case (
    [0, 0, qr/version/], [34, 1, qr/session/], [35, 0, qr/cipher/], [37, 1, qr/compression/],
) {
    my $bad = $sh;
    substr($bad, $case->[0], 1) = chr($case->[1]);
    rejected sub { server_hello($bad) }, $case->[2], 'reject inconsistent ServerHello';
}
my $retry = $sh;
substr($retry, 2, 32) = pack 'H*', 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';
rejected sub { server_hello($retry) }, qr/HelloRetryRequest/, 'retry must name a new group';
rejected sub { server_hello($sh . 'x') }, qr/trailing/, 'no bytes after extensions';
for my $case (
    ["\0\0\0\0" x 2, qr/Duplicate/],
    [pack('nn', 43, 0), qr/Unexpected/],
    [pack('nnnCa*', 16, 5, 3, 2, 'h2'), qr/ALPN/],
    [pack('nn', 0, 0), qr/server_name/],
    [pack('nnnC', 10, 3, 1, 0), qr/groups/],
) {
    rejected sub { check_extensions(pack('n/a*', $case->[0]), 0) }, $case->[1], 'invalid extension';
}
rejected sub { certificates("\0" x 4) }, qr/Missing/, 'empty chain';
rejected sub { signature("\4\1\0\0") }, qr/CertificateVerify/, 'no PKCS#1 v1.5 for CertificateVerify';
my $algorithms = pack('n4', 13, 4, 2, 0x0403);
for my $case (
    ["\0\0\0", qr/Missing/],
    [pack('C/a* n/a*', 'context', $algorithms), qr/context/],
    [pack('C n/a*', 0, $algorithms x 2), qr/Duplicate/],
    [pack('C n/a*', 0, pack('n3', 13, 2, 0)), qr/Invalid/],
    [pack('C n/a*', 0, $algorithms . pack('n3C', 50, 3, 1, 1)), qr/Invalid/],
    [pack('C n/a*', 0, $algorithms . pack('nn', 51, 0)), qr/Unexpected/],
) {
    rejected sub { certificate_request($case->[0]) }, $case->[1], 'invalid CertificateRequest';
}

my $client = state('ServerHello', private => $v{private}, first => { hello => $v{ch} });
rejected sub { $client->write('x') }, qr/not writable/, 'no early data';
my $wire = raw(20, "\1") . raw(22, substr($v{sh}, 0, 1)) . raw(22, substr($v{sh}, 1)) . raw(20, "\1");
$client->feed($_) for split //, $wire;
is $client->{server_hs}, $v{s_hs}, 'fragmented ServerHello and dummy CCS';
is $client->{client_hs}, $v{c_hs}, 'CCS excluded from transcript';
my $server = $class->new($v{s_hs});
my $ee = message(8, "\0\0");
$client->feed($server->seal(22, substr($ee, 0, 2)) . $server->seal(22, substr($ee, 2)));
is $client->{state}, 'Certificate', 'reassembled encrypted handshake';
my $request = message(13, pack('C n/a*', 0, $algorithms . pack('nn', 0xff01, 0)));
$client->feed($server->seal(22, $request));
ok $client->{requested}, 'allow optional request and ignore unknown request extensions';
is $client->drain, '', 'defer empty Certificate until server is authenticated';
rejected sub { $client->feed($server->seal(22, message(20, 'x' x 32))) },
    qr/Unexpected handshake/, 'cannot skip certificate verification';
is $client->drain, '', 'no client Finished on failure';
rejected sub { $client->feed('') }, qr/failed/, 'failure is terminal';

# Start immediately after CertificateVerify in the public trace. The RFC's
# 1024-bit example certificate is outside our supported certificate profile.
my sub before_finished () {
    my $transcript = Digest::SHA->new(256)->add($v{ch}, $v{sh}, substr($v{flight}, 0, -36));
    return state('Finished', suite => cipher_suite(0x1301), transcript => $transcript, master => $v{master},
        client_hs => $v{c_hs}, server_hs => $v{s_hs},
        reader => $class->new($v{s_hs}), writer => $class->new($v{c_hs}));
}

my $fin = message(20, $v{server_finished});
my $valid = $class->new($v{s_hs})->seal(22, $fin);
for my $case (
    [22, $fin ^ ("\1" x length $fin), qr/Unexpected handshake/],
    [22, substr($fin, 0, -1) . "\0", qr/Invalid server Finished/],
    [22, $fin . 'x', qr/key change/],
    [23, 'early', qr/Premature/],
    [22, '', qr/Empty handshake/],
    [20, "\1", qr/inner TLS/],
    [21, "\2\x28", qr/alert 40/],
) {
    my $c = before_finished();
    rejected sub { $c->feed($class->new($v{s_hs})->seal($case->@[0,1])) }, $case->[2], 'bad handshake record';
    ok !$c->pending && !$c->connected, 'no application data';
}
my $c = before_finished();
$c->feed($valid . $v{encrypted_ticket} . $v{server_data});
ok $c->connected, 'coalesced Finished, ticket and application record';
is $c->drain, $v{encrypted_finished}, 'exact client Finished under handshake keys';
ok !$c->idle, 'unread plaintext';
is $c->read(100), pack('C*', 0 .. 49), 'first server application bytes';
ok $c->idle, 'safe to reuse';
$c->feed($v{server_close} . 'ignored');
ok $c->eof, 'ignore bytes after authenticated close_notify';
rejected sub { $c->write('x') }, qr/not writable/, 'no writes after shutdown';

my sub established () {
    return state('connected', reader => $class->new($v{s_ap}), writer => $class->new($v{c_ap}));
}

$c = established();
$server = $class->new($v{s_ap});
$c->feed($server->seal(22, message(4, 'opaque')) . $server->seal(21, "\1\x5a"));
ok $c->connected, 'ignore an unused ticket and user_canceled';
$c->feed($server->seal(21, "\1\0"));
ok $c->eof, 'wait for close_notify after user_canceled';

$c = established();
$server = $class->new($v{s_ap});
my $update = message(24, "\1");
$c->feed($server->seal(22, $update) . $server->update->seal(23, 'after update'));
is $c->read(12), 'after update', 'read sequence reset';
my $writer = $class->new($v{c_ap});
is $c->drain, $writer->seal(22, message(24, "\0")), 'acknowledge KeyUpdate under old keys';
$c->write('updated');
is $c->drain, $writer->update->seal(23, 'updated'), 'write sequence reset';
$c->feed("\x17");
ok !$c->idle, 'partial record prevents reuse';

{
    my $client = established();
    my $peer = $class->new($v{s_ap});
    my $bad = $peer->seal(23, 'discard me');
    vec($bad, length($bad) - 1, 8) ^= 1;
    my $attempts = 0;
    my $suite = $client->{reader}{suite};
    my $open = $suite->{open};
    local $suite->{open} = sub { ++$attempts; $open->(@_) };
    $client->write('queued');
    rejected sub { $client->feed($bad) }, qr/authentication failed/, 'bad tag is fatal';
    is $attempts, 1, 'never retry a failed record';
    is $client->pending, 0, 'no unauthenticated plaintext';
    is $client->drain, '', 'discard queued output on failure';
    rejected sub { $client->feed('') }, qr/connection failed/, 'cannot reuse a failed connection';
}

my $long = established();
my $peer = $class->new($v{c_ap});
$long->{writer}{seq} = $peer->{seq} = 2**24 - 1;
$long->write('fresh');
my $rekey = $peer->seal(22, message(24, "\0"));
is $long->drain, $rekey . $peer->update->seal(23, 'fresh'), 'rotate before writer limit';
$long->{updates} = 2**48 - 1;
my $incoming = $class->new($v{s_ap});
$long->feed($incoming->seal(22, $update) . $incoming->update->seal(23, 'last'));
is $long->read(4), 'last', 'peer may update after our last sending epoch';
is $long->drain, '', 'ignore reciprocal update request at the send epoch limit';
$long->{writer}{seq} = 2**24 - 1;
rejected sub { $long->write('never') }, qr/update limit/, 'stop at the send epoch limit';
is $long->drain, '', 'no output past last write epoch';

for my $case (
    [raw(20, "\1"), qr/encrypted/],
    [raw(21, "\1\0"), qr/encrypted/],
    [pack('Cnn', 23, 0x0303, 16402), qr/Oversized/],
    [raw(23, 'x' x 17), qr/authentication/],
    [$class->new($v{s_ap})->seal(22, message(24, "\2")), qr/KeyUpdate/],
    [$class->new($v{s_ap})->seal(22, "\x18\0\0\xff"), qr/KeyUpdate/],
    [$class->new($v{s_ap})->seal(22, $request), qr/post-handshake/],
    [$class->new($v{s_ap})->seal(22, message(1, '')), qr/post-handshake/],
) {
    rejected sub { established()->feed($case->[0]) }, $case->[1], 'invalid post-handshake record';
}
$c = established();
$server = $class->new($v{s_ap});
$c->feed($server->seal(22, "\4"));
rejected sub { $c->feed($server->seal(23, 'x')) }, qr/Interleaved/, 'cannot interleave application data';
my $asked = state('Certificate', requested => 1, reader => $class->new($v{s_hs}));
rejected sub { $asked->feed($class->new($v{s_hs})->seal(22, $request)) },
    qr/Unexpected handshake/, 'reject repeated CertificateRequest';
done_testing;
