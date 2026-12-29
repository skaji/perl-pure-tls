use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Digest::SHA qw(sha256);
use IPC::Open2 qw(open2);
use Perl::Standalone::TLS::Native ();

# Optional differential check. The vectors mode reproduces the fixtures
# in t/aead.t so the ordinary test suite can run without Node.js.
my $mode = shift // 'random';
my @sizes = (0 .. 33, map { my $n = 1 << $_; ($n - 1, $n, $n + 1) } 6 .. 14);
my $count = $mode eq 'all' ? 16386 : $mode eq 'vectors' ? scalar(@sizes) : shift // 1024;
die "Usage: $0 all | vectors | random [count]\n"
    unless $mode =~ /\A(?:all|vectors|random)\z/ && $count =~ /\A[1-9][0-9]*\z/ && !@ARGV;

my $native = Perl::Standalone::TLS::Native->instance;
my @dispatch = ("\0");
push @dispatch, $native->{dispatch} if ord($native->{dispatch});

my $pid = open2(my $reader, my $writer, 'node', '-e', <<'JS');
const { createCipheriv } = require('node:crypto');
const lines = require('node:readline').createInterface({input: process.stdin});
lines.on('line', line => {
    const [name, ...fields] = line.split(' ');
    const [key, iv, header, plain] = fields.map(x => Buffer.from(x, 'hex'));
    const cipher = createCipheriv(name, key, iv, {authTagLength: 16});
    cipher.setAAD(header);
    const sealed = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
    console.log(sealed.toString('hex'));
});
JS

my sub reference ($name, @args) {
    print {$writer} join(' ', $name, map { unpack 'H*', $_ } @args), "\n" or die $!;
    my $hex = <$reader> // die "Node.js stopped while processing $name\n";
    $hex =~ s/\r?\n\z//;
    return pack 'H*', $hex;
}

my $bytes = $mode eq 'vectors' ? pack('C*', 0 .. 255) x 65
                              : join('', map { sha256("input $_") } 0 .. 600);
my $rejected = 0;
for my $suite (
    ['aes-128-gcm',       16, 'seal',        'open'],
    ['aes-256-gcm',       32, 'seal',        'open'],
    ['chacha20-poly1305', 32, 'chacha_seal', 'chacha_open'],
) {
    my ($name, $length, $seal, $open) = $suite->@*;
    my $digest = Digest::SHA->new(256);
    my $key = substr($bytes, 0, $length);
    for my $i (0 .. $count - 1) {
        # Use deterministic inputs to reproduce failures. In random mode
        # switch keys every eight records and vary offsets and lengths.
        my $seed = sha256("record $i");
        my ($len, $start) = unpack 'NC', $seed;
        my $n = $mode eq 'all' ? $i : 1 + $len % 16385;
        my $iv = substr($seed, 8, 8) . pack('N', $i);
        if ($mode eq 'vectors') {
            $n = $sizes[$i];
            $iv = pack('N3', 0x01020304, 0x05060708, $n);
            $start = 0;
        } elsif ($mode eq 'random' && $i % 8 == 0) {
            $key = substr(sha256("$name key $i"), 0, $length);
        }
        my $plain = substr($bytes, $start, $n);
        my @args = ($key, $iv, pack('Cnn', 23, 0x0303, $n + 16));
        my $expected = reference($name, @args, $plain);
        if ($mode eq 'vectors') {
            $digest->add($expected);
            say "$name 17 bytes: " . unpack('H*', $expected) if $n == 17;
        }
        for my $dispatch ($seal eq 'seal' ? @dispatch : $native->{dispatch}) {
            local $native->{dispatch} = $dispatch;
            my $case = "$name $mode case $i ($n bytes, dispatch " . ord($dispatch) . ")";
            die "seal mismatch at $case\n" unless $native->$seal(@args, $plain) eq $expected;
            die "open mismatch at $case\n" unless $native->$open(@args, $expected) eq $plain;
            next unless $mode eq 'random';
            for my $change ([1, $i % 12], [2, $i % 5], [3, $len % $n], [3, $n + $i % 16]) {
                my ($field, $offset) = $change->@*;
                my @bad = (@args, $expected);
                vec($bad[$field], $offset, 8) ^= 1 << ($i % 8);
                my $got = eval { $native->$open(@bad) };
                die "Expected authentication failure at $case, field $field byte $offset\n"
                    unless !defined($got) && $@ =~ /authentication failed/;
                ++$rejected;
            }
        }
    }
    # Reject even an authentic record if the inner plaintext is too long.
    my @args = ($key, "\xff" x 12, pack('Cnn', 23, 0x0303, 16386 + 16));
    my $oversize = reference($name, @args, substr($bytes, 0, 16386));
    eval { $native->$open(@args, $oversize) };
    die "$name accepted an oversized record\n" unless $@ =~ /record size/;
    say "$name SHA-256: " . $digest->hexdigest if $mode eq 'vectors';
    say "$name matched Node.js on $count records (seal and open)";
}
close $writer or die $!;
close $reader or die $!;
waitpid($pid, 0);
die "Node.js exited with status $?\n" if $?;
say "Rejected $rejected modified records" if $rejected;
