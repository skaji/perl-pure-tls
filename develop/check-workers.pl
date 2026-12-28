use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use POSIX ();
use Test::More;
use Digest::SHA qw(sha256_hex);
use Perl::Pure::TLS::Client;
use Perl::Pure::TLS::Record;

# From the checkout root, run perl -Ilib -Idevelop/lib develop/check-workers.pl.
# Start an isolated pool before creating sockets or TLS keys. Only the
# children exit abruptly, only when processing connection D.
plan skip_all => 'requires a single-threaded Unix process' if $^O eq 'MSWin32' || threads->can('tid');
my $owner = $$;
my $serial = 0;
my $open = \&Perl::Pure::TLS::Record::open;
{
    no warnings 'redefine';
    *Perl::Pure::TLS::Record::open = sub {
        if ($$ == $owner) {
            ++$serial;
        } elsif ($_[0]{secret} eq 'D' x 32) {
            POSIX::_exit(0);
        }
        goto &$open;
    };
}
{
    no warnings 'redefine';
    my $batch = \&Perl::Pure::TLS::Record::_open_batch;
    *Perl::Pure::TLS::Record::_open_batch = sub {
        ++$serial if $$ == $owner;
        goto &$batch;
    };
}
require Perl::Pure::TLS::Parallel;
Perl::Pure::TLS::Parallel->start(2, 1, 1);

my $record = 'Perl::Pure::TLS::Record';
my @body = ('a' x 1536, 'b' x 1536);
my %wire;
for my $id ('A' .. 'E') {
    my $writer = $record->new($id x 32);
    $wire{$id} = join '', map { $writer->seal(23, $_) } @body;
}
# Node.js createHmac and createCipheriv on the five streams in order.
is sha256_hex(join '', @wire{'A' .. 'E'}),
    'deb2a967ebe4777619a117bce120b05853dd331004e3172de522464b8a353369', 'independent TLS vectors';

my sub connection ($id) {
    return bless {
        state => 'connected', fragment => '', wire => '', idle => 0,
        plaintext => '', outgoing => '', reader => $record->new($id x 32),
    }, 'Perl::Pure::TLS::Client';
}

my sub accepted ($id) {
    my $client = connection($id);
    my $before = $serial;
    Perl::Pure::TLS::Parallel::_feed($client, $wire{$id});
    is $serial, $before, "$id used workers without serial replay";
    ok $client->read(4096) eq join('', @body), "$id returned both records in order";
    is $client->{reader}{seq}, 2, "$id committed both sequence numbers";
}

my sub rejected ($id, $reason) {
    my $client = connection($id);
    $client->{outgoing} = 'queued';
    eval { Perl::Pure::TLS::Parallel::_feed($client, $wire{$id}) };
    like $@, $reason, "$id rejected the batch";
    is $client->pending, 0, "$id released no plaintext";
    is $client->drain, '', "$id discarded queued output";
    eval { $client->feed('') };
    like $@, qr/connection failed/, "$id cannot resume";
}

accepted('A');
vec($wire{B}, length($wire{B}) - 1, 8) ^= 1;
rejected('B', qr/authentication failed/);
ok $serial, 'the serial engine handled the bad tag';
accepted('C');

subtest 'replay a KeyUpdate read ahead during parallel processing' => sub {
    my $client = connection('F');
    $client->{writer} = $record->new('W' x 32);
    my $server = $record->new('F' x 32);
    my $head = join '', map { $server->seal(23, $_) } @body;
    my $tail = $server->seal(22, "\x18\0\0\1\1");
    $server = $server->update;
    $tail .= $server->seal(23, 'new');

    # A short pipe write puts the request and first new-key record in
    # the next sysread. Closing the writer keeps later reads from blocking.
    pipe(my $read, my $write) or die "pipe: $!";
    syswrite($write, $tail) == length($tail) or die "pipe write: $!";
    close $write or die "pipe close: $!";
    my $old = $client->{reader};
    my $before = $serial;
    Perl::Pure::TLS::Parallel::_feed($client, $head, $read);
    ok $old->{parallel} && $serial > $before, 'workers handed the batch back for serial replay';
    undef $old;
    ok $client->read(4096) eq join('', @body, 'new'), 'deliver both epochs once in wire order';
    is $client->{reader}{seq}, 1, 'only the new-key record advanced the new sequence';

    my $next = join '', map { $server->seal(23, $_) } reverse @body;
    my $bad = join '', map { $server->seal(23, $_) } @body;
    # Node.js createHmac and createCipheriv for both receive keys and the reply.
    is sha256_hex($head . $tail . $client->drain . $next . $bad),
        'dfe53ef34841ceeb3510bcdeda62f91a5e4fc732fa80499c6fc48ac03aa3615f',
        'the client responded to the KeyUpdate exactly once under its old key';
    $before = $serial;
    Perl::Pure::TLS::Parallel::_feed($client, $next);
    is $serial, $before, 'workers resumed with the new key without replay';
    ok $client->read(4096) eq join('', reverse @body), 'new-key records stayed in order';
    is $client->{reader}{seq}, 3, 'workers continued the new sequence';

    vec($bad, length($bad) - 1, 8) ^= 1;
    $client->write('queued');
    eval { Perl::Pure::TLS::Parallel::_feed($client, $bad) };
    like $@, qr/authentication failed/, 'reject a damaged tag after KeyUpdate';
    is $client->pending, 0, 'discard the entire damaged batch';
    is $client->drain, '', 'discard queued output after failure';
    is $client->{state}, 'failed', 'the damaged connection cannot resume';
};

rejected('D', qr/Worker (?:read|write) failed/);
rejected('E', qr/Worker pool unavailable/);
done_testing;
