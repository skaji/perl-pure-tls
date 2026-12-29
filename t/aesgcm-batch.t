use v5.24;
use warnings;
use experimental qw(lexical_subs signatures bitwise);

use Test::More;
use Digest::SHA ();
use Perl::Pure::TLS::CipherSuite qw(cipher_suite);
use Perl::Pure::TLS::Client;
use Perl::Pure::TLS::Record;

my $record = 'Perl::Pure::TLS::Record';

# Include every batch capacity, both sides of each internal boundary,
# and carries in all four low sequence bytes. The aggregate ciphertext
# digests were generated independently with Node.js HMAC and AES-GCM.
for my $case (
    [0x1301, 'c36cc1c30c1ad9018e271626637d53f732572a291001ba6ad3e670a4a8abd369'],
    [0x1302, '51cd4a356a95aa4081a4f4adb68476ad492b9105fa8176b7145ad4a5f86388ef'],
) {
    my $suite = cipher_suite($case->[0]);
    my $secret = 't' x ($suite->{bits} / 8);
    my ($reader, $writer) = map { $record->new($secret, $suite) } 1 .. 2;
    my $digest = Digest::SHA->new(256);
    my $hi = 0x80ffedfe;
    for my $count (2, 4) {
        my @seq = (0, 0xff, 0xffff, 0xffffff, 0x7fffffff, 0x80000000, 0xffff0000, 0x8fffffff, 0xfffffffb);
        for my $n (1024, 1025, 2048, 2049, 4096, 4097, 8192, 8193, 16384) {
            my $lo = shift @seq;
            $reader->{seq} = $lo;
            $reader->{high} = ++$hi;
            my $header = pack('Cnn', 23, 0x0303, $n + 17);
            my ($wire, $expected) = ('', '');
            for my $j (0 .. $count - 1) {
                # Use the single-record AEAD to send above our normal
                # transmit limit. Only the receiving side reaches here.
                my $iv = $writer->{iv} ^. pack('x4NN', $hi, $lo + $j);
                my $plain = chr(97 + $j) x $n;
                $wire .= $header . $writer->{key}->seal($iv, $header, $plain . "\x17");
                $expected .= $plain;
            }
            $digest->add($wire);
            my ($used, $body) = $reader->_open_batch($wire, $n + 17);
            ok $used == length($wire) && $body eq $expected, "$suite->{name} $count records of $n bytes";
            is_deeply [$reader->@{qw(high seq)}], [$hi, $lo + $count], 'advance only the consumed records';
        }
    }
    is $digest->hexdigest, $case->[1], 'independent TLS records including headers and tags';
}

# Cross a sequence carry within the eight-record layout and compare
# against independently sealed single records on both sides of the cap.
for my $id (0x1301, 0x1302) {
    my $suite = cipher_suite($id);
    for my $length (1024, 1025, 2049, 4096, 4097) {
        my $secret = pack('n', $length) x ($suite->{bits} / 16);
        my ($in, $out) = map { $record->new($secret, $suite) } 1 .. 2;
        $in->{seq} = $out->{seq} = 0xfffc;
        my @data = map { chr($_) x $length } 1 .. 8;
        my $wire = join '', map { $out->seal(23, $_) } @data;
        my ($used, $body) = $in->_open_batch($wire, $length + 17);
        my $count = $length <= 4096 ? 8 : 4;
        ok $used == $count * ($length + 22) && $body eq join('', @data[0 .. $count - 1])
            && $in->{seq} == 0xfffc + $count, "$suite->{name} $count records of $length bytes";
    }
}

# A suite can decline batching entirely or for a particular size.
for my $case ([0x1301, 1023], [0x1303, 1024]) {
    my ($id, $length) = $case->@*;
    my ($in, $out) = map { $record->new('r' x 32, cipher_suite($id)) } 1 .. 2;
    my $wire = join '', map { $out->seal(23, $_ x $length) } 'a', 'b';
    my @batch = $in->_open_batch($wire, $length + 17);
    ok !@batch && !$in->{seq}, "leave suite $id and $length bytes for single-record reads";
    my ($type, $body) = $in->open(substr($wire, 0, 5), substr($wire, 5, $length + 17));
    is_deeply [$type, $body], [23, 'a' x $length], 'first record still opens normally';
}

my sub connected () {
    return bless {
        state => 'connected', idle => 0, wire => '', fragment => '',
        plaintext => '', outgoing => '', reader => $record->new('r' x 32),
    }, 'Perl::Pure::TLS::Client';
}

my $size = 1024;
my $sender = $record->new('r' x 32);
my $wire = join '', map { $sender->seal(23, $_ x $size) } 'a' .. 'h';
my $stride = $size + 22;
{
    my $characters = $wire;
    utf8::upgrade($characters);
    eval { connected()->feed($characters) };
    like $@, qr/requires byte strings/, 'batched input must also be octets';
}
for my $i (0 .. 7) {
    my $bad = $wire;
    vec($bad, ($i + 1) * $stride - 1, 8) ^= 1;
    my $client = connected();
    eval { $client->feed($bad) };
    like $@, qr/authentication failed/, "reject changed tag in lane $i";
    is $client->pending, 0, 'discard all buffered plaintext';
    eval { $client->feed($wire) };
    like $@, qr/connection failed/, 'cannot reuse a failed connection';
}

# A different header in the second half must leave that half untouched.
for my $i (4 .. 7) {
    my $mixed = $wire;
    substr($mixed, $i * $stride + 3, 2) = pack('n', $size + 18);
    my $in = $record->new('r' x 32);
    my ($used, $body) = $in->_open_batch($mixed, $size + 17);
    ok $used == 4 * $stride && $in->{seq} == 4 && length($body) == 4 * $size,
        "stop after four records if header $i differs";
}

my $client = connected();
$client->feed(substr($wire, 0, -1));
is $client->pending, 7 * $size, 'only consume complete records';
$client->feed(substr($wire, -1));
ok $client->read(8192) eq join('', map { $_ x $size } 'a' .. 'h'), 'preserve wire order across reads';

# A padded KeyUpdate has exactly the same outer length as its neighbors.
# Opening later records with the old key would incorrectly fail here.
$sender = $record->new('r' x 32);
my $before = $sender->seal(23, 'a' x $size);
my $header = substr($before, 0, 5);
my $nonce = $sender->{iv} ^. pack('x8N', 1);
my $update = $header . $sender->{key}->seal($nonce, $header,
    "\x18\0\0\1\0\x16" . ("\0" x ($size - 5)));
$sender = $sender->update;
my $after = join '', map { $sender->seal(23, $_ x $size) } 'b' .. 'g';
$client = connected();
$client->feed($before . $update . $after);
ok $client->read(8192) eq join('', map { $_ x $size } 'a' .. 'g'), 'replay at a padded KeyUpdate';
is $client->{reader}{seq}, 6, 'new epoch starts at zero';

my $reader = $record->new('r' x 32);
$reader->{seq} = 0xfffffffe;
my @batch = $reader->_open_batch($wire, $size + 17);
ok !@batch && $reader->{seq} == 0xfffffffe, 'defer low-word wrap to the normal record reader';
# Two records still fit before the low word wraps, even when four do not.
$reader->{seq} = 0xfffffffd;
my $last_pair = '';
for my $seq (0xfffffffd, 0xfffffffe) {
    my $iv = $reader->{iv} ^. pack('x8N', $seq);
    $last_pair .= $header . $reader->{key}->seal($iv, $header, ('x' x $size) . "\x17");
}
my ($used, $body) = $reader->_open_batch($last_pair, $size + 17);
ok $used == length($last_pair) && $body eq 'x' x (2 * $size) && $reader->{seq} == 0xffffffff,
    'check low-word capacity against the selected batch size';
done_testing;
