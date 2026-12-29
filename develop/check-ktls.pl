use v5.24;
use warnings;
use experimental qw(lexical_subs signatures bitwise);

use IO::Socket::INET;
use Test::More;
use Perl::Standalone::TLS::KTLS;
use Perl::Standalone::TLS::CipherSuite qw(cipher_suite);
use Perl::Standalone::TLS::Record;

my $rekey = shift // 'auto';
my $chacha = shift // '';
die "Usage: $0 [auto|require|reject] [chacha]\n"
    unless !@ARGV && ($chacha eq '' || $chacha eq 'chacha') && $rekey =~ /\A(?:auto|require|reject)\z/;
die "Unsupported kTLS ABI\n" unless Perl::Standalone::TLS::KTLS::supported();

# Supply matching application secrets to a native TLS sender and a
# kernel receiver. Exercise the socket wrapper, including failure state.
my sub pair ($id = 0x1301) {
    my $listener = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1, Proto => 'tcp',
    ) or die "listen: $!";
    my $tx = IO::Socket::INET->new(
        PeerAddr => '127.0.0.1', PeerPort => $listener->sockport, Proto => 'tcp',
    ) or die "connect: $!";
    my $rx = $listener->accept or die "accept: $!";
    my $suite = cipher_suite($id);
    my $secret = pack 'C*', 1 .. $suite->{bits} / 8;
    my ($writer, $reader, $peer) = map { Perl::Standalone::TLS::Record->new($_, $suite) }
        scalar(reverse $secret), $secret, $secret;
    my $client = bless {
        state => 'connected', idle => 0, wire => '', fragment => '', plaintext => '',
        outgoing => '', suite => $suite, reader => $reader, writer => $writer,
    }, 'Perl::Standalone::TLS::Client';
    my $tls = bless {
        fh => $rx, client => $client, timeout => 2, pid => $$, tid => 0,
    }, 'Perl::Standalone::TLS::KTLS';
    return ($tls, $peer, $tx);
}

my sub send_wire ($tx, $wire) {
    my $offset = 0;
    while ($offset < length $wire) {
        my $n = syswrite($tx, $wire, length($wire) - $offset, $offset) or die "write: $!";
        $offset += $n;
    }
}

my sub failure ($tls, $why, $name) {
    my $output = eval { $tls->read(100) };
    like $@, $why, $name;
    ok !defined($output) && !$tls->pending && !$tls->reusable, 'no plaintext or reuse';
    eval { $tls->read(1) };
    like $@, qr/TLS connection failed/, 'failure is terminal';
}

for my $id (0x1301, 0x1302, $chacha ? (0x1303) : ()) {
    my ($tls, $sender, $tx) = pair($id);
    # Complete a header split across the handshake boundary in user space.
    # The next record has a non-zero sequence number when kTLS starts.
    my $prefix = $sender->seal(23, 'prefix');
    $tls->{client}->feed(substr($prefix, 0, 3, ''));
    send_wire($tx, $prefix . $sender->seal(22, "\4\0\0") . $sender->seal(22, "\1t")
        . $sender->seal(23, "test\0") . $sender->seal(21, "\1\0"));
    is $tls->read(6), 'prefix', 'finish outstanding ciphertext before handoff';
    is $tls->read(2), 'te', 'partial read after handoff';
    ok $tls->{ktls}, "kTLS active for $sender->{suite}{name}";
    is $tls->pending, 3, 'pending application data';
    is $tls->read(3), "st\0", 'keep embedded null bytes';
    is $tls->read(1), '', 'peer close_notify';
    ok $tls->eof, 'clean close';
    ok $tls->{fh}->blocking, 'restore socket mode';

    ($tls, $sender, $tx) = pair($id);
    my $wire = $sender->seal(23, 'tamper');
    vec($wire, length($wire) - 1, 8) ^= 1;
    send_wire($tx, $wire);
    failure($tls, qr/kTLS receive failed/, 'reject modified tag');
}
{
    my ($tls, $sender, $tx) = pair();
    my ($hi, $lo) = (0x80123456, 0xffffffff);
    $tls->{client}{reader}->@{qw(high seq)} = ($hi, $lo);
    # Use the AEAD directly to test a receive counter above our own
    # sending limit. Cross a carry into the high word between records.
    my $header = pack('Cnn', 23, 0x0303, 18);
    for my $index (0, 1) {
        my $iv = $sender->{iv} ^. pack('x4NN', $hi + $index, $index ? 0 : $lo);
        send_wire($tx, $header . $sender->{suite}{seal}->($sender->{key}, $iv, $header, "$index\x17"));
        is $tls->read(1), "$index", '64-bit sequence and carry';
    }
}
{
    my ($tls, $sender, $tx) = pair();
    my $header = pack('Cnn', 23, 0x0303, 25);
    send_wire($tx, $header . $sender->{suite}{seal}->(
        $sender->{key}, $sender->{iv}, $header, "abc\x17" . ("\0" x 5)));
    is $tls->read(10), 'abc', 'remove padding and preserve the application type';
}
{
    my ($tls, $sender, $tx) = pair();
    my $first = $sender->seal(23, 'first');
    send_wire($tx, $first . $first);
    # A coalescing kernel may report EBADMSG before returning any bytes.
    my $got = eval { $tls->read(5) };
    if (defined $got) {
        is $got, 'first', 'only the valid prefix can be returned';
        failure($tls, qr/kTLS receive failed/, 'reject replayed record');
    } else {
        like $@, qr/kTLS receive failed/, 'reject replay in a coalesced read';
        ok !$tls->pending && !$tls->reusable, 'do not reuse after replay';
    }
}
{
    my ($tls, $sender, $tx) = pair();
    send_wire($tx, $sender->seal(23, 'first'));
    is $tls->read(5), 'first', 'read before TCP EOF';
    close $tx;
    failure($tls, qr/missing close_notify/, 'reject unexpected TCP EOF');
}
{
    my ($tls, $sender, $tx) = pair();
    send_wire($tx, $sender->seal(22, "\4\0") . $sender->seal(23, 'bad'));
    failure($tls, qr/Interleaved handshake fragments/, 'check post-handshake ordering');
}
{
    my ($tls, $sender, $tx) = pair();
    send_wire($tx, $sender->seal(21, "\2\x28"));
    failure($tls, qr/TLS alert 40/, 'preserve alerts');
}
{
    my ($tls, $sender, $tx) = pair();
    send_wire($tx, $sender->seal(22, "\x18\0\0") . $sender->seal(22, "\1\0"));
    failure($tls, qr/fragmented KeyUpdate/, 'fail immediately on a split KeyUpdate');
}
{
    my ($tls, $sender, $tx) = pair();
    my $wire = $sender->seal(22, "\x18\0\0\1\1");
    my $next = $sender->update;
    send_wire($tx, $wire . $next->seal(23, 'updated'));
    my $got = eval { $tls->read(7) };
    my $err = $@;
    if (defined $got) {
        isnt $rekey, 'reject', 'kernel supports rekey';
        is $got, 'updated', 'use new keys for queued application data';
        is $tls->{client}{updates}, 1, 'sent reciprocal update';
        send_wire($tx, $sender->seal(23, 'old'));
        failure($tls, qr/kTLS receive failed/, 'reject stale traffic keys');
    } else {
        isnt $rekey, 'require', 'kernel cannot rekey';
        like $err, qr/kTLS KeyUpdate failed/, 'old kernels fail closed';
        ok !$tls->pending && !$tls->reusable, 'never return to raw reads';
    }
}
done_testing;
