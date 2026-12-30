use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Config;
use Test::More;
use Perl::Standalone::TLS;

my sub create () {
    return Perl::Standalone::TLS::Client->new('localhost', 't/data/root.pem');
}

my $parent = create();
SKIP: {
    skip 'Perl without ithreads', 2 unless $Config{useithreads};
    require threads;
    my $tls = bless {client => $parent, pid => $$, tid => threads->tid}, 'Perl::Standalone::TLS';
    my $thread = threads->create(sub {
        return 0 if $tls->reusable || $tls->pending || $tls->eof;
        eval { $tls->write('x') };
        return $@ =~ /across processes or threads/ && length(create()->drain);
    });
    ok $thread->join, 'thread can only use its own client';
    ok length($parent->drain), 'thread exit leaves original handle intact';
}
SKIP: {
    skip 'No native fork', 2 unless $Config{d_fork} && $^O ne 'MSWin32';
    require POSIX;
    my $other = create();
    my $pid = fork // die "fork: $!";
    if (!$pid) {
        my $id = $other->{id};
        undef $other;
        eval { Perl::Standalone::TLS::Native->instance->call("D$id") };
        POSIX::_exit(1) unless $@ =~ /Invalid TLS handle/;
        POSIX::_exit(eval { length(create()->drain) } ? 0 : 1);
    }
    waitpid($pid, 0);
    is $?, 0, 'fresh connection in child';
    ok length($other->drain), 'parent still owns the original handle';
}
done_testing;
