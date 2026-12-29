use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);
use experimental qw(bitwise);

use Test::More;
use Digest::SHA qw(sha256_hex);
use Perl::Standalone::TLS::CipherSuite qw(cipher_suite);
use Perl::Standalone::TLS::Client;
use Perl::Standalone::TLS::Native ();
use Perl::Standalone::TLS::Record;

my $native = Perl::Standalone::TLS::Native->instance;
my $record = 'Perl::Standalone::TLS::Record';

# Node.js HMAC and AES-GCM records with high sequence numbers. Send
# directly through the AEAD to model peers above our transmit limit.
for my $case (
    [0x1301, 'c36cc1c30c1ad9018e271626637d53f732572a291001ba6ad3e670a4a8abd369'],
    [0x1302, '51cd4a356a95aa4081a4f4adb68476ad492b9105fa8176b7145ad4a5f86388ef'],
) {
    my $suite = cipher_suite($case->[0]);
    my $reader = $record->new('t' x ($suite->{bits} / 8), $suite);
    my $digest = Digest::SHA->new(256);
    my $hi = 0x80ffedfe;
    for my $count (2, 4) {
        my @seq = (0, 0xff, 0xffff, 0xffffff, 0x7fffffff, 0x80000000, 0xffff0000, 0x8fffffff, 0xfffffffb);
        for my $n (1024, 1025, 2048, 2049, 4096, 4097, 8192, 8193, 16384) {
            my $lo = shift @seq;
            $reader->{seq} = $lo;
            $reader->{high} = ++$hi;
            my $header = pack('Cnn', 23, 0x0303, $n + 17);
            for my $j (0 .. $count - 1) {
                my $iv = $reader->{iv} ^. pack('x4NN', $hi, $lo + $j);
                my $plain = chr(97 + $j) x $n;
                my $sealed = $native->seal($reader->{key}, $iv, $header, $plain . "\x17");
                $digest->add($header, $sealed);
                my ($type, $body) = $reader->open($header, $sealed);
                ok $type == 23 && $body eq $plain, "$suite->{name} $n bytes at $hi:$lo + $j";
            }
            is_deeply [$reader->@{qw(high seq)}], [$hi, $lo + $count], 'advance the record sequence';
        }
    }
    is $digest->hexdigest, $case->[1], 'independent TLS records including headers and tags';
}

# Node.js createHmac and createCipheriv, including the TLS header in the
# digest. Repeating the same sequence after KeyUpdate must use new keys.
my $bytes = pack('C*', 0 .. 255) x 65;
my ($in, $out) = map { $record->new(substr($bytes, 0, 32)) } 1 .. 2;
my @records = (
    [ 4096, '37f3d2a79ee0932c16e5b35f794d183391f79bab264efd73ba765223ca485791'],
    [16384, '3465af76f86d07b318e441f0dbb1650daa8cb98659a9130706e67b9a630e8803'],
    [ 4096, '0d6ca38e8b3c48172be6576df522148a1dd5204caca7ccca6c34ec01a45aa3ea'],
    [ 4096, 'd5adcc68d77996264066d39b773f0712d0b95000224b6efdd6bb1419affa8fe6'],
    [ 4096, 'f198d2cbb510b3369db08e5f955fccb4f4496cfafc852247b177403245f1e5eb'],
    [16384, 'dd019359028bfef85068a391ae5b69485095b4451beefa4715fc3e34852908d1'],
    [ 4096, 'dbc217d9b1431d6df2cfe965ccdf1a3ec655cfc11bf2145c2175bb3ac8c732c6'],
    [ 4096, '5ffce9170be0b4d9fc9fc49677a092901288bc4190bc840e01d493229cf1ba12'],
);
my $first;
for my $i (0 .. $#records) {
    if ($i == 4) {
        eval { $in->update->open(substr($first, 0, 5), substr($first, 5)) };
        like $@, qr/authentication failed/, 'reject old sequence zero under the next key';
        ($in, $out) = ($in->update, $out->update);
    }
    my ($n, $digest) = $records[$i]->@*;
    my $plain = substr($bytes, 0, $n);
    my $wire = $out->seal(23, $plain);
    $first //= $wire;
    is sha256_hex($wire), $digest, "AES-128 record $i with $n data bytes";
    my ($type, $got) = $in->open(substr($wire, 0, 5), substr($wire, 5));
    ok $type == 23 && $got eq $plain, "read AES-128 record $i";
}

my sub connected () {
    return bless {
        state => 'connected', idle => 0, wire => '', fragment => '',
        plaintext => '', outgoing => '', reader => $record->new('r' x 32),
    }, 'Perl::Standalone::TLS::Client';
}

# A failed record invalidates the entire connection, including earlier
# plaintext that the caller has not read yet.
my $size = 1024;
my $sender = $record->new('r' x 32);
my $wire = join '', map { $sender->seal(23, $_ x $size) } 'a' .. 'h';
my $stride = $size + 22;
{
    my $characters = $wire;
    utf8::upgrade($characters);
    eval { connected()->feed($characters) };
    like $@, qr/requires byte strings/, 'input must be octets';
}
for my $i (0 .. 7) {
    my $bad = $wire;
    vec($bad, ($i + 1) * $stride - 1, 8) ^= 1;
    my $client = connected();
    eval { $client->feed($bad) };
    like $@, qr/authentication failed/, "reject changed tag in record $i";
    is $client->pending, 0, 'discard all buffered plaintext';
    eval { $client->feed($wire) };
    like $@, qr/connection failed/, 'cannot reuse a failed connection';
}

my $client = connected();
$client->feed(substr($wire, 0, -1));
is $client->pending, 7 * $size, 'only consume complete records';
$client->feed(substr($wire, -1));
ok $client->read(8192) eq join('', map { $_ x $size } 'a' .. 'h'), 'preserve wire order across reads';

# A padded KeyUpdate has exactly the same outer length as its neighbors.
$sender = $record->new('r' x 32);
my $before = $sender->seal(23, 'a' x $size);
my $header = substr($before, 0, 5);
my $nonce = $sender->{iv} ^. pack('x8N', 1);
my $update = $header . $native->seal($sender->{key}, $nonce, $header,
    "\x18\0\0\1\0\x16" . ("\0" x ($size - 5)));
$sender = $sender->update;
my $after = join '', map { $sender->seal(23, $_ x $size) } 'b' .. 'g';
$client = connected();
$client->feed($before . $update . $after);
ok $client->read(8192) eq join('', map { $_ x $size } 'a' .. 'g'), 'switch keys at a padded KeyUpdate';
is $client->{reader}{seq}, 6, 'new epoch starts at zero';

done_testing;
