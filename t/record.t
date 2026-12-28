use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Pure::TLS::Record;
use Perl::Pure::TLS::X25519 ();
use lib 't/lib';
use Trace;

my %v = Trace::load();
is Perl::Pure::TLS::X25519::shared_secret(@v{qw(private peer)}), $v{shared}, 'RFC 8448 shared secret';

my sub decode ($reader, $wire) {
    return [$reader->open(substr($wire, 0, 5), substr($wire, 5))];
}

my $class = 'Perl::Pure::TLS::Record';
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
done_testing;
