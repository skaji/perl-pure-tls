use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Errno qw(ECHILD EAGAIN EINTR);
use POSIX ();
use Test::More;
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
use Perl::Standalone::TLS::Client;
use Perl::Standalone::TLS::Record;

# Exercise a short request, then a child that stalls partway through
# a reply. The stall ends by itself if the parent's deadline regresses.
plan skip_all => 'requires a single-threaded Unix process' if $^O eq 'MSWin32' || threads->can('tid');
my $owner = $$;
my $retry = 0;
pipe(my $wait, my $release) or die "pipe: $!";
my $sibling = fork // die "fork: $!";
if (!$sibling) {
    close $release;
    vec(my $mask = '', fileno($wait), 1) = 1;
    my $n = select($mask, undef, undef, 12);
    POSIX::_exit($n > 0 && sysread($wait, my $done, 1) == 1 ? 37 : 38);
}
close $wait;
pipe(my $notice, my $report) or die "pipe: $!";
BEGIN {
    *CORE::GLOBAL::syswrite = sub {
        my ($fd, $buf, $n, $off) = @_;
        $n //= length $buf;
        $off //= 0;
        if ($$ == $owner && $n > 33 && ++$retry <= 2) {
            $! = $retry == 1 ? EAGAIN : EINTR;
            return undef;
        }
        if ($$ != $owner && !$off && $n > 4 && substr($buf, 4, 1) eq 's') {
            # Write the frame length and only two bytes of its body.
            CORE::syswrite($fd, $buf, 6) == 6 or POSIX::_exit(2);
            CORE::syswrite($report, pack('N', $$)) == 4 or POSIX::_exit(3);
            select(undef, undef, undef, 12);
            POSIX::_exit(4);
        }
        # Force partial writes in both directions on the first job.
        return CORE::syswrite($fd, $buf, $n > 97 ? 97 : $n, $off);
    };
}
require Perl::Standalone::TLS::Parallel;
Perl::Standalone::TLS::Parallel->start(1, 2, 2);
close $report;
my $writer = Perl::Standalone::TLS::Record->new('w' x 32);
my $client = bless {
    state => 'connected', fragment => '', wire => '', idle => 0,
    plaintext => '', outgoing => '', reader => Perl::Standalone::TLS::Record->new('w' x 32),
}, 'Perl::Standalone::TLS::Client';

my $first = join '', map { $writer->seal(23, $_ x 1024) } 'a', 'b';
Perl::Standalone::TLS::Parallel::_feed($client, $first);
ok $retry > 2, 'retry EAGAIN and EINTR while sending a job';
ok $client->read(4096) eq ('a' x 1024) . ('b' x 1024), 'short transfers preserve wire order';
my $stalled = join '', map { $writer->seal(23, $_ x 1024) } 's', 't';
$client->{outgoing} = 'queued';
my $start = clock_gettime(CLOCK_MONOTONIC);
eval { Perl::Standalone::TLS::Parallel::_feed($client, $stalled) };
my $error = $@;
my $elapsed = clock_gettime(CLOCK_MONOTONIC) - $start;
like $error, qr/Worker timed out/, 'partial worker reply cannot block the parent';
cmp_ok $elapsed, '<', 10, 'deadline and cleanup completed before the child woke';
is $client->pending, 0, 'partial plaintext was not released';
is $client->drain, '', 'queued output was discarded';
is $client->{state}, 'failed', 'the connection cannot resume';
is sysread($notice, my $pid, 4), 4, 'the child sent a partial reply';
if (length($pid) == 4) {
    my $child = unpack('N', $pid);
    ok waitpid($child, POSIX::WNOHANG()) < 0 && $! == ECHILD, 'the stalled worker was reaped';
}
is waitpid($sibling, POSIX::WNOHANG()), 0, 'unrelated fixture child is still running';
local $SIG{PIPE} = 'IGNORE';
CORE::syswrite($release, 'x');
is waitpid($sibling, 0), $sibling, 'the fixture owner can reap its own child';
is $? >> 8, 37, 'unrelated child exited normally';
done_testing;
