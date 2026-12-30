use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Standalone::TLS::Client;

my $class = 'Perl::Standalone::TLS::Client';
my $ca = 't/data/root.pem';
for my $host ('', '.', 'a..b', '-bad', 'bad-', '*.example.test', "foo\0.example.test",
              'a' x 64, '127.1', '0x7f000001', '192.0.2.999', '0177.0.0.1', '[::1', '1:2:3') {
    ok !eval { $class->new($host, $ca) }, "reject invalid hostname $host";
}
for my $host ('127.0.0.1', '[2001:db8::1]', '::1') {
    ok $class->new($host, $ca), "allow $host";
}
eval { $class->new('localhost', 't/client.t') };
like $@, qr/No supported trust anchors/, 'refuse a file without roots';
my $client = $class->new('EXAMPLE.ORG.', $ca);
my $hello = $client->drain;
like $hello, qr/example\.org/, 'normalized SNI';
like $hello, qr{http/1\.1}, 'HTTP/1.1 offered';
ok !$client->connected && !$client->idle, 'handshake pending';

# Only the pooling hint uses framing. The native library still consumes
# every byte, including an incomplete record, immediately.
my $wire = pack('Cnn', 23, 0x0303, 4) . 'abcd';
for my $size (1 .. length($wire) + 1) {
    my $stub = bless {connected => 1, plaintext => '', header => '', remaining => 0}, $class;
    my $stream = $wire x 3;
    while (length $stream) {
        my $chunk = substr($stream, 0, $size, '');
        # Test the pooling hint independently of the contents of the record.
        no warnings 'redefine';
        local *Perl::Standalone::TLS::Native::call = sub { pack 'NCCC', length($chunk), 1, 0, 0 };
        $stub->{id} = '';
        $stub->{native} = Perl::Standalone::TLS::Native->instance;
        $stub->{cipher_suite} = 'test';
        $stub->feed($chunk);
        is !!$stub->idle, !(length($stream) % length($wire)), "pool only at a boundary (chunk $size)";
    }
    delete $stub->{id};
}

done_testing;
