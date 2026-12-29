use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Pure::TLS::Client;
use Perl::Pure::TLS::CipherSuite qw(cipher_suite);
use Perl::Pure::TLS::Native;
use Perl::Pure::TLS::Wire qw(message);
use lib 't/lib';
use Trace;

plan skip_all => 'Set PURE_TLS_TEST_NATIVE=1 to test native connections'
    unless $ENV{PURE_TLS_TEST_NATIVE};

my $aes = cipher_suite(0x1301);
my $aes256 = cipher_suite(0x1302);
my $cha = cipher_suite(0x1303);
my %v = Trace::load();
my sub start () {
    no warnings 'redefine';
    local *Perl::Pure::TLS::Random::bytes = sub { return ('r' x 32) . $v{private} };
    my $client = Perl::Pure::TLS::Client->new('example.org', 'unused');
    $client->drain;
    # Use the exact transcript from RFC 8448 with the same private key.
    $client->{first}{hello} = $v{ch};
    return $client;
}

my $client = start();
my $active = Perl::Pure::TLS::Native::backend();
isa_ok $active, 'Perl::Pure::TLS::Native::Crypto', 'automatic backend';
is start()->{crypto}, $active, 'another connection shares the tested backend';
ok(Perl::Pure::TLS::Native->enable, 'explicit enable after automatic selection');
ok(Perl::Pure::TLS::Native->try_enable, 'repeated initialization succeeds');
is Perl::Pure::TLS::Native::backend(), $active, 'reuse the tested backend';
for my $pure ($aes, $aes256) {
    my $native = cipher_suite($pure->{id});
    isnt $native->{open}, $pure->{open}, 'accelerated receiver';
    isnt $native->{seal}, $pure->{seal}, 'accelerated writer';
    ok !$native->{prepare} && !$native->{open_batch}, 'no Perl key preparation or batches';
    ok $pure->{prepare} && $pure->{open_batch}, 'original suite left intact';
}
isnt cipher_suite(0x1303)->{open}, $cha->{open}, 'ChaCha20-Poly1305 native receiver';
isnt cipher_suite(0x1303)->{seal}, $cha->{seal}, 'ChaCha20-Poly1305 native writer';

my $record = 'Perl::Pure::TLS::Record';
ok(Perl::Pure::TLS::Native->disable, 'disable for new connections');
is cipher_suite(0x1301), $aes, 'new record contexts use Perl';
my $pure_client = start();
my $hello = pack('C n n/a*', 22, 0x0303, $v{sh});
{
    no warnings 'redefine';
    my $calls = 0;
    my $x25519 = \&Perl::Pure::TLS::Native::Crypto::x25519;
    local *Perl::Pure::TLS::Native::Crypto::x25519 = sub { ++$calls; goto &$x25519 };
    $client->feed($hello);
    is $calls, 1, 'the first handshake still uses native X25519 after disable';
}
my $reader = $client->{reader}{suite};
isnt $reader->{open}, $aes->{open}, 'ServerHello selects native reader';
isnt $client->{writer}{suite}{seal}, $aes->{seal}, 'ServerHello selects native writer';
ok(Perl::Pure::TLS::Native->enable, 'enable again for new connections');
$pure_client->feed($hello);
is $pure_client->{reader}{suite}, $aes, 'handshake started while disabled keeps Perl';
ok start()->{crypto}, 'next connection uses native again';
Perl::Pure::TLS::Native->disable;

# Resume after CertificateVerify, as in t/client.t. The RFC's sample
# certificate is too small for this client's certificate policy.
$client->{state} = 'Finished';
$client->{transcript}->add(substr($v{flight}, 0, -36));
$client->feed($record->new($v{s_hs}, $aes)->seal(22, message(20, $v{server_finished})));
is $client->drain, $v{encrypted_finished}, 'client Finished matches RFC 8448';
is $client->{reader}{suite}, $reader, 'application data keeps the native receiver';
my $peer = $record->new($v{s_ap}, $aes);

my $wire = $peer->seal(23, 'before') . $peer->seal(22, message(24, "\1"));
$peer = $peer->update;
$wire .= $peer->seal(23, 'after');
$client->feed(substr($wire, 0, 7, ''));
is $client->pending, 0, 'partial ciphertext yields no plaintext';
$client->feed($wire);
is $client->read(100), 'beforeafter', 'receive across KeyUpdate';
is $client->{reader}{suite}, $reader, 'KeyUpdate keeps the native receiver';
is $client->drain, $record->new($v{c_ap}, $aes)->seal(22, message(24, "\0")),
    'native writer acknowledges the key change';

my $bad = $peer->seal(23, 'discard me');
vec($bad, length($bad) - 1, 8) ^= 1;
my $attempts = 0;
my $open = $reader->{open};
local $reader->{open} = sub { ++$attempts; $open->(@_) };
local $aes->{open} = sub { die "Unexpected Perl retry" };
eval { $client->feed($bad) };
like $@, qr/authentication failed/, 'authentication error is fatal';
is $attempts, 1, 'exactly one open attempt';
is $client->pending, 0, 'no unauthenticated data';
eval { $client->feed('') };
like $@, qr/connection failed/, 'failed TLS connection cannot be reused';
done_testing;
