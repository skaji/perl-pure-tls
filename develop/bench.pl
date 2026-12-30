use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use File::Spec;
use File::Temp;
use IPC::Open3 qw(open3);
use Time::HiRes qw(time);
use lib 't/lib';
use Loopback;

my ($mode, $runs, $script) = @ARGV;
$runs //= 9;
die "Usage: $0 https [runs]\n       $0 startup [runs] [packed-script]\n"
    unless @ARGV && $runs =~ /\A[1-9][0-9]*\z/
        && (($mode eq 'https' && @ARGV <= 2) || ($mode eq 'startup' && @ARGV <= 3));
my $server = Loopback->start;
my $url = $server->url;
say "Perl $^V on $^O, medians after one warm-up (n=$runs)";

my sub median (@samples) {
    my @sorted = sort { $a <=> $b } @samples;
    return ($sorted[int(@sorted / 2)] + $sorted[int($#sorted / 2)]) / 2;
}

if ($mode eq 'startup') {
    $script //= 'native-build/native-get.pl';
    die "Missing $script\n" unless -f $script;
    local $ENV{SSL_CERT_FILE} = $server->ca_file;
    local $ENV{LC_ALL} = 'C';
    delete @ENV{qw(PERL5LIB PERLLIB PERL5OPT)};

    # Include interpreter startup, the first connection and process teardown.
    my @cmd = ($^X, '--', $script, '--peer', '127.0.0.1', $url . '1k');
    if (-x '/usr/bin/time') {
        unshift @cmd, '/usr/bin/time', '-l' if $^O eq 'darwin';
        unshift @cmd, '/usr/bin/time', '-f', 'rss=%M' if $^O eq 'linux';
    }
    my $expected = pack('C*', 0 .. 255) x 4;
    my (@times, @rss);
    for my $i (0 .. $runs) {
        my $log = File::Temp->new;
        my $start = time;
        my $pid = open3(my $in, my $out, '>&' . fileno($log), @cmd);
        close $in;
        binmode $out, ':raw' or die "Set read mode: $!";
        local $/;
        my $body = <$out> // '';
        close $out;
        waitpid($pid, 0) == $pid or die "Wait for client: $!";
        my $status = $?;
        my $elapsed = time - $start;
        seek $log, 0, 0 or die "Rewind log: $!";
        my $diagnostics = <$log> // '';
        die "Packed GET failed\n$diagnostics" if $status || $body ne $expected;
        next unless $i;
        push @times, $elapsed;
        push @rss, $1 / 1048576 if $diagnostics =~ /^\s*(\d+)\s+maximum resident set size/m;
        push @rss, $1 / 1024 if $diagnostics =~ /^rss=(\d+)/m;
    }
    printf "Startup + 1 KiB GET  %.2f ms\n", 1000 * median(@times);
    printf "Peak RSS             %.2f MiB\n", median(@rss) if @rss == $runs;
    exit;
}

require HTTP::Tiny;
die "Put the HTTP::Tiny fork first in \@INC\n" unless HTTP::Tiny->can('SSL_backend');
my $dir = File::Temp->newdir;
my $file = File::Spec->catfile($dir, 'download.bin');
my $expected = pack('C*', 0 .. 255) x 40960;
my $suite;

my sub client () {
    return HTTP::Tiny->new(
        SSL_backend => 'Perl::Standalone::TLS', verify_SSL => 1,
        SSL_options => { SSL_ca_file => $server->ca_file },
        proxy => undef, http_proxy => undef, https_proxy => undef, max_redirect => 0,
    );
}

my sub check ($res, $bulk) {
    die "HTTPS request failed: $res->{content}" unless $res->{status} == 200;
    my $negotiated = $res->{headers}{'x-cipher-suite'} // die "Missing cipher suite\n";
    $suite //= $negotiated;
    die "Cipher suite changed\n" unless $suite eq $negotiated;
    if (!$bulk) {
        die "Unexpected response\n" unless $res->{content} =~ /\ATLSv1\.3 localhost (\d+)\n\z/;
        return $1;
    }
    open my $fh, '<:raw', $file or die "Read download: $!";
    local $/;
    die "Wrong download content\n" unless <$fh> eq $expected;
    close $fh or die "Close download: $!";
    unlink $file or die "Remove download: $!";
}

for my $case (['short', ''], ['10 MiB / 4 KiB', '10m'], ['10 MiB / 16 KiB', '10m-16k']) {
    my ($label, $path) = $case->@*;
    my $target = $url . $path;
    for my $reuse (0, 1) {
        my ($http, $id);
        if ($reuse) {
            $http = client();
            $id = check($http->get($url, {peer => '127.0.0.1'}), 0);
        }
        my @times;
        for my $i (0 .. $runs) {
            $http = client() unless $reuse;
            my $opt = {peer => '127.0.0.1'};
            my $start = time;
            my $res = $path ? $http->mirror($target, $file, $opt) : $http->get($target, $opt);
            my $elapsed = time - $start;
            check($res, $path);
            push @times, $elapsed if $i;
        }
        # The fixture assigns each accepted connection a unique ID.
        die "Connection changed\n" if $reuse && check($http->get($url, {peer => '127.0.0.1'}), 0) != $id;
        printf "%-5s %-15s %8.3f ms\n", $reuse ? 'reuse' : 'new', $label, 1000 * median(@times);
    }
}
say "Negotiated $suite";
