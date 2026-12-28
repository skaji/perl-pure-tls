use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Digest::SHA qw(sha256);
use IPC::Open2 qw(open2);
use Perl::Pure::TLS::AESGCM;

# Optional differential check. Keep Node.js out of the ordinary test suite.
my $mode = shift // 'random';
my $count = $mode eq 'all' ? 16625 : shift // 1024;
die "Usage: $0 all | random [count]\n"
    unless $mode =~ /\A(?:all|random)\z/ && $count =~ /\A[1-9][0-9]*\z/ && !@ARGV;

my $pid = open2(my $reader, my $writer, 'node', '-e', <<'JS');
const { createCipheriv } = require('node:crypto');
const lines = require('node:readline').createInterface({input: process.stdin});
lines.on('line', line => {
    const [key, iv, aad, plain] = line.split(' ').map(x => Buffer.from(x, 'hex'));
    const aes = createCipheriv('aes-' + key.length * 8 + '-gcm', key, iv);
    aes.setAAD(aad);
    const sealed = Buffer.concat([aes.update(plain), aes.final(), aes.getAuthTag()]);
    console.log(sealed.toString('hex'));
});
JS

# Use deterministic pseudorandom slices so a failing case can be repeated.
# In all mode keep one AES-128 key across every legal input length. In
# random mode alternate 128- and 256-bit keys every eight records.
my $bytes = join '', map { sha256("input $_") } 0 .. 600;
my ($key, $in, $out);
my $rejected = 0;
for my $i (0 .. $count - 1) {
    if (!$i || ($mode eq 'random' && $i % 8 == 0)) {
        $key = substr(sha256("$mode key $i"), 0, $i % 16 ? 32 : 16);
        ($in, $out) = map { Perl::Pure::TLS::AESGCM->new($key) } 1 .. 2;
    }
    my $seed = sha256("record $i");
    my ($len, $a, $start) = unpack 'NnC', $seed;
    my $iv = substr($seed, 8, 8) . pack('N', $i);
    my $n = $mode eq 'all' ? $i : 1 + $len % 16624;
    my $aad = $mode eq 'all' ? pack('Cnn', 23, 0x0303, $n + 16)
                             : substr($bytes, $start, 1 + $a % 256);
    my $plain = substr($bytes, 256 + $start, $n);
    my $case = "$mode case $i (" . (8 * length $key) . "-bit key, $n data bytes)";

    print {$writer} join(' ', map { unpack 'H*', $_ } $key, $iv, $aad, $plain), "\n" or die $!;
    my $hex = <$reader> // die "Node.js stopped at $case\n";
    $hex =~ s/\r?\n\z//;
    my $expected = pack 'H*', $hex;
    die "seal mismatch at $case\n" unless $out->seal($iv, $aad, $plain) eq $expected;
    die "open mismatch at $case\n" unless $in->open($iv, $aad, $expected) eq $plain;
    next if $mode eq 'all';

    for my $change ([0, $i % 12], [1, $i % length($aad)], [2, $len % $n], [2, $n + $i % 16]) {
        my ($field, $offset) = $change->@*;
        my @args = ($iv, $aad, $expected);
        vec($args[$field], $offset, 8) ^= 1 << ($i % 8);
        my $got = eval { $in->open(@args) };
        die "Expected authentication failure at $case, field $field byte $offset\n"
            unless !defined($got) && $@ =~ /authentication failed/;
        ++$rejected;
    }
}
close $writer or die $!;
close $reader or die $!;
waitpid($pid, 0);
die "Node.js exited with status $?\n" if $?;
say "Matched Node.js on $count records (seal and open)";
say "Rejected $rejected modified records" if $rejected;
