use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Time::HiRes qw(time);
use lib 't/lib';
use Loopback;

my $runs = shift // 9;
my $script = 'native-build/native-get.pl';
die "Usage: $0 [runs]\n" unless !@ARGV && $runs =~ /\A[1-9]\d*\z/;
die "Build $script first\n" unless -f $script;
my $server = Loopback->start;
local $ENV{SSL_CERT_FILE} = $server->ca_file;
delete @ENV{qw(PERL5LIB PERLLIB PERL5OPT)};
my $expected = pack('C*', 0 .. 255) x 4;

# Start a fresh process for every sample and discard the first run.
for my $request (0, 1) {
    my @args = $request ? ('--peer', '127.0.0.1', $server->url . '1k') : ('--check');
    my @times;
    for my $i (0 .. $runs) {
        my $start = time;
        open my $fh, '-|', $^X, $script, @args or die "Start client: $!";
        binmode $fh, ':raw' or die "Set read mode: $!";
        local $/;
        my $body = <$fh> // '';
        close $fh or die "Packed client failed";
        my $elapsed = 1000 * (time - $start);
        die "Unexpected response" unless $body eq ($request ? $expected : '');
        push @times, $elapsed if $i;
    }
    my @sorted = sort { $a <=> $b } @times;
    my $median = ($sorted[int($runs / 2)] + $sorted[int(($runs - 1) / 2)]) / 2;
    printf "%-20s %7.2f ms  [%s]\n", $request ? 'Startup + 1 KiB GET' : 'Startup',
        $median, join(' ', map { sprintf '%.2f', $_ } @times);
}
