use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Digest::SHA qw(sha256 sha384);
use Perl::Standalone::TLS::Client;
use Perl::Standalone::TLS::Wire qw(server_hello signature);
use lib 't/lib';
use Trace;

my %v = Trace::load();
my $marker = pack 'H*', 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';
my $version = pack 'n3', 43, 2, 0x0304;
my $change = pack 'n3', 51, 2, 23;

my sub cookie ($bytes) { return pack('nn n/a*', 44, length($bytes) + 2, $bytes) }
my sub hello ($ext, $suite = 0x1301, $random = $marker) {
    my $body = pack('n a32 C n C n/a*', 0x0303, $random, 0, $suite, 0, $ext);
    return pack('N', (2 << 24) | length $body) . $body;
}

my sub record ($bytes) { return pack('Cn n/a*', 22, 0x0303, $bytes) }

my sub start () {
    no warnings 'redefine';
    local *Perl::Standalone::TLS::Random::bytes = sub ($size) {
        die "unexpected size" if $size != 64;
        return ('r' x 32) . $v{private};
    };
    my $client = Perl::Standalone::TLS::Client->new('example.org', 'unused');
    my $wire = $client->drain;
    return ($client, substr($wire, 5));
}

# Decode the client's offer independently, including nested vector lengths.
my sub offer ($raw) {
    my ($header, $legacy, $random, $session, $suites, $compression, $block, $tail)
        = unpack('N n a32 C/a* n/a* C/a* n/a* a*', $raw);
    is $header, (1 << 24) + length($raw) - 4, 'ClientHello length';
    is $legacy, 0x0303, 'legacy version';
    is $session, '', 'no legacy session';
    is $compression, "\0", 'null compression';
    is $tail, '', 'exact extension block length';
    my %ext;
    while (length($block)) {
        my ($id, $length) = unpack 'nn', $block;
        die "malformed extension" if length($block) < 4 || length($block) < 4 + $length || exists $ext{$id};
        substr($block, 0, 4, '');
        $ext{$id} = substr($block, 0, $length, '');
    }
    return { random => $random, suites => $suites, ext => \%ext };
}

my ($c, $ch1) = start();
my $first = offer($ch1);
is $first->{suites}, pack('n3', 0x1301, 0x1303, 0x1302), 'three supported suites in preference order';
my $ext = $first->{ext};
is $ext->{43}, "\2\3\4", 'offer TLS 1.3 only';
is $ext->{10}, pack('n3', 4, 29, 23), 'both supported groups';
is substr($ext->{51}, 0, 6), pack('n3', 36, 29, 32), 'one X25519 share';
my @schemes = (0x0403, 0x0503, 0x0804, 0x0805, 0x0806);
is $ext->{13}, pack('n*', 10, @schemes), 'CertificateVerify schemes';
is $ext->{50}, pack('n*', 16, @schemes, 0x0401, 0x0501, 0x0601), 'certificate schemes';
ok !exists($ext->{44}), 'no initial cookie';
for my $id (@schemes) {
    is_deeply [signature(pack('n n/a*', $id, 'sig'))], ['sig', $id], 'pass both signature and scheme';
}
for my $bad (0x0401, 0x0501, 0x0601, 0x0603, 0x0807, 0x0809) {
    ok !eval { signature(pack('n n/a*', $bad, 'sig')); 1 }, 'reject unoffered CertificateVerify scheme';
}
ok !eval { signature(pack('nn', 0x0403, 0)); 1 }, 'reject an empty signature';

# A cookie-only retry keeps the X25519 key pair and hashes the synthetic
# message with the suite's SHA-384, not the ECDHE shared secret width.
my $value = "\x00cookie\xff";
my $hrr = hello($version . cookie($value), 0x1302);
$c->feed(record(substr($hrr, 0, 3)) . record(substr($hrr, 3)));
my $wire = $c->drain;
my $ch2 = substr($wire, 5);
is $wire, record($ch2), 'second ClientHello uses record version 0x0303';
my $second = offer($ch2);
is delete $second->{ext}{44}, pack('n/a*', $value), 'echo opaque cookie';
is_deeply $second, $first, 'cookie-only retry preserves the entire first offer';
my $prefix = "\xfe\0\0\x30" . sha384($ch1) . $hrr . $ch2;
is $c->{transcript}->clone->digest, sha384($prefix), 'synthetic message_hash with SHA-384';
my $sh = hello($version . pack('nnn n/a*', 51, 36, 29, $v{peer}), 0x1302, 's' x 32);
$c->feed(record($sh));
is $c->{transcript}->clone->digest, sha384($prefix . $sh), 'hash includes final ServerHello exactly once';
is length($c->{server_hs}), 48, 'derive SHA-384 traffic secrets';
ok !exists $c->{private}, 'discard ephemeral secret after key agreement';

# A large cookie makes both the input and the response span records.
($c, $ch1) = start();
$value = "a" x 20000;
$hrr = hello($change . $version . cookie($value));
{
    no warnings 'redefine';
    local *Perl::Standalone::TLS::Random::bytes = sub ($size) { return "\x11" x $size };
    $c->feed(record(substr($hrr, 0, 16384)) . record(substr($hrr, 16384)));
}
$wire = $c->drain;
is substr($wire, 0, 5), pack('Cnn', 22, 0x0303, 16384), 'fragment large retry';
my $last = substr($wire, 16389);
is $last, record(substr($last, 5)), 'final fragment header';
$ch2 = substr($wire, 5, 16384) . substr($last, 5);
$second = offer($ch2);
is delete($second->{ext}{44}), pack('n/a*', $value), 'echo full cookie across fragments';
my $new_share = delete $second->{ext}{51};
is substr($new_share, 0, 7), pack('n3C', 69, 23, 65, 4), 'one uncompressed P-256 share';
ok Perl::Standalone::TLS::EC::public_key('p256', substr($new_share, 6)), 'valid P-256 public point';
delete $first->{ext}{51};
is_deeply $second, $first, 'only cookie and key share change';
is $c->{transcript}->clone->digest, sha256("\xfe\0\0\x20", sha256($ch1), $hrr, $ch2),
    'SHA-256 transcript excludes all record headers';
eval { $c->feed(record($v{sh})) };
like $@, qr/Unexpected ServerHello group/, 'cannot revert to X25519 after a P-256 request';
is $c->drain, '', 'no output on failure';

for my $case (
    [$version, 'no change'],
    [$change, 'missing supported_versions'],
    [$version . $version . $change, 'duplicate extension'],
    [$version . pack('n3', 51, 2, 29), 'already offered share'],
    [$version . pack('n3', 51, 2, 24), 'unsupported group'],
    [$version . pack('nnC', 51, 1, 23), 'short group'],
    [$version . cookie(''), 'empty cookie'],
    [$version . pack('n3', 44, 2, 1), 'short cookie'],
    [$version . pack('n3a2', 44, 4, 1, 'xx'), 'trailing cookie data'],
    [$version . $change . pack('nn', 16, 0), 'unsolicited extension'],
    [pack('n3', 43, 2, 0x0303) . $change, 'downgrade'],
) {
    my ($extensions, $name) = $case->@*;
    ok !eval { server_hello(substr(hello($extensions), 4)); 1 }, "reject $name";
}
for my $case (
    [hello($version . cookie('again')), qr/Second HelloRetryRequest/],
    [$sh, qr/Changed cipher suite/],
    [hello($version . cookie('extra'), 0x1301, 's' x 32), qr/Unexpected ServerHello extension/],
) {
    ($c) = start();
    $c->feed(record(hello($version . cookie('first'))));
    $c->drain;
    eval { $c->feed(record($case->[0])) };
    like $@, $case->[1], 'reject inconsistent second server flight';
    ok !$c->connected && !length($c->drain), 'no output after a rejected retry';
}
done_testing;
