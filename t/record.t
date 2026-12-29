use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Standalone::TLS::CipherSuite qw(cipher_suite);
use Perl::Standalone::TLS::Record;
use Perl::Standalone::TLS::Native ();
use lib 't/lib';
use Trace;

my %v = Trace::load();
is(Perl::Standalone::TLS::Native->instance->x25519(@v{qw(private peer)}), $v{shared}, 'RFC 8448 shared secret');

my sub decode ($reader, $wire) {
    return [$reader->open(substr($wire, 0, 5), substr($wire, 5))];
}

my $class = 'Perl::Standalone::TLS::Record';
my $read = $class->new($v{s_hs});
is_deeply decode($read, $v{encrypted_flight}), [22, $v{flight}], 'server flight';
my $write = $class->new($v{c_hs});
is $write->seal(22, "\x14\0\0\x20" . $v{client_finished}), $v{encrypted_finished}, 'client Finished';
$read = $class->new($v{s_ap});
$write = $class->new($v{c_ap});
is_deeply decode($read, $v{encrypted_ticket}), [22, $v{ticket}], 'NewSessionTicket';
my $data = pack 'C*', 0 .. 49;
is $write->seal(23, $data), $v{client_data}, 'client application data';
is_deeply decode($read, $v{server_data}), [23, $data], 'server application data';
is $write->seal(21, "\1\0"), $v{client_close}, 'client close_notify';
is_deeply decode($read, $v{server_close}), [21, "\1\0"], 'server close_notify';

for my $pos (1, 5, -1) {
    my $wire = $v{encrypted_flight};
    substr($wire, $pos, 1) ^= "\1";
    ok !eval { decode($class->new($v{s_hs}), $wire); 1 }, "reject corruption at byte $pos";
}
my $reader = $class->new($v{s_ap});
decode($reader, $v{encrypted_ticket});
ok !eval { decode($reader, $v{encrypted_ticket}); 1 }, 'reject replay';
my $max = "\0" x 16384;
is_deeply decode($read->update, $read->update->seal(23, $max)), [23, $max], 'full record after KeyUpdate';
ok !eval { $write->seal(23, $max . 'x'); 1 }, 'reject oversized record';
$write->{seq} = 2**24;
ok !eval { $write->seal(23, 'x'); 1 }, 'stop before traffic key usage limit';

# Node crypto.createHmac and createCipheriv. Sequence 0, then 1, then 0
# under a new secret, including the record header as associated data.
for my $case (
    [0x1302, 48, qw(
        1703030018385606507a6cd292f896a0c5291e4646cd0e8fd351493b1b
        1703030018ed70009cab2f693e7bb0c57a4659c7559325dc97334cec59
        17030300185cf4daebe867fb6127c7f9a2295f907c8162f336ff3937da
    )],
    [0x1303, 32, qw(
        1703030018c2cf12926814def66b26eb9ed8de5c7a40e1ec1d5d7e6c7d
        17030300187bd44cb6e84da7c4cb2687439477f194f79acccb9183e770
        1703030018626a48975dc0a28637f4efcfac077fb92b4b0706bfb8e6e9
    )],
) {
    my ($id, $size, @records) = $case->@*;
    my $suite = cipher_suite($id);
    my $secret = pack 'C*', 0 .. $size - 1;
    my ($in, $out) = map { $class->new($secret, $suite) } 1 .. 2;
    for my $i (0 .. 2) {
        ($in, $out) = ($in->update, $out->update) if $i == 2;
        my $wire = pack 'H*', $records[$i];
        is $out->seal(23, 'payload'), $wire, "$suite->{name} write $i";
        is_deeply decode($in, $wire), [23, 'payload'], "$suite->{name} read $i";
    }
    ok !eval { decode($in, pack 'H*', $records[0]); 1 }, 'reject record under old keys';
    ok !eval { $class->new($secret . "\0", $suite); 1 }, 'reject wrong secret length';
}

# Independent Node ChaCha20-Poly1305 records at the 32- and 64-bit
# sequence boundaries. Long-lived peers can send past our own limit.
my $large = $class->new("\xaa" x 32, cipher_suite(0x1303));
$large->{seq} = 0xffffffff;
for my $hex (qw(
    170303001897c4e61c5b6d18fd75aefdaf47998ccc59cc33ee862e0c4f
    170303001818992f1961828c498f15881f2af1db064dcdb929e9ac353a
)) {
    is_deeply decode($large, pack 'H*', $hex), [23, 'payload'], 'carry sequence into high word';
}
$large->{seq} = $large->{high} = 0xffffffff;
my $last = pack 'H*', '17030300186419086ad2d0505993d9d5683da1d0ecfdbb61d0913909ef';
is_deeply decode($large, $last), [23, 'payload'], 'last 64-bit sequence';
eval { decode($large, $last) };
like $@, qr/sequence exhausted/, 'never wrap a record nonce';
done_testing;
