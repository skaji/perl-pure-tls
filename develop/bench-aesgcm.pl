use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Config;
use Getopt::Long qw(GetOptions);
use Time::HiRes qw(time);
use Perl::Standalone::TLS::CipherSuite qw(cipher_suite);
use Perl::Standalone::TLS::Native ();

my ($mirror, $fixture, $no_reference);
GetOptions('file' => \$mirror, 'fixture=s' => \$fixture, 'no-reference' => \$no_reference)
    or die "Invalid benchmark options\n";
my $mode = shift // 'records';
my $runs = shift // 5;
my $size = shift;
my $experiment = $mode eq 'ktls' ? 'Perl::Standalone::TLS::KTLS'
               : $mode eq 'workers' ? 'Perl::Standalone::TLS::Parallel' : undef;
my $workers = $mode eq 'workers' ? shift // 8 : undef;
my $download = $mode eq 'download' || defined $experiment;
die "Usage: $0 records [runs] [bytes]\n"
  . "       $0 https [runs] [short|4|16|sizes]\n"
  . "       $0 download|ktls [runs] [short|4|16] [--file]\n"
  . "       $0 workers [runs] [both|4|16] [workers] [--file]\n"
  . "       Add --fixture PATH to use a prebuilt HTTPS server.\n"
  . "       Add --no-reference to omit IO::Socket::SSL.\n"
    unless !@ARGV && $runs =~ /\A[1-9][0-9]*\z/
        && ($mode eq 'records' || $mode eq 'https' || $download)
        && ($mode ne 'records' || !($no_reference || defined $fixture))
        && (!$mirror || ($download && ($size // '') ne 'short'))
        && (!defined($size) || ($mode eq 'workers' ? $size =~ /\A(?:both|4|16)\z/
            : $mode eq 'https' ? $size =~ /\A(?:short|4|16|sizes)\z/
            : $download ? $size =~ /\A(?:short|4|16)\z/
            : $size =~ /\A[1-9][0-9]*\z/ && $size <= 16385));

undef $size if $mode eq 'workers' && ($size // '') eq 'both';
my @suites = (0x1301, 0x1302, 0x1303);
$| = 1;
say "Perl $^V ($Config{archname}, IV $Config{ivsize} bytes)";
say "Median of $runs samples";
my $start = time;
Perl::Standalone::TLS::Native->instance;
printf "Native TLS initialization and self-tests took %.2f ms\n", (time - $start) * 1000;

# Each row reports a median per operation, discarding a full warm-up
# sample. Check the last result of each batch outside the timed section.
my sub measure ($name, $bytes, $count, $work, $check) {
    my @times;
    for my $run (0 .. $runs) {
        my $result;
        my $start = time;
        $result = $work->() for 1 .. $count;
        my $elapsed = (time - $start) / $count;
        $check->($result);
        push @times, $elapsed if $run;
    }
    my @sorted = sort { $a <=> $b } @times;
    my $median = ($sorted[int($runs / 2)] + $sorted[int(($runs - 1) / 2)]) / 2;
    my $rate = $bytes ? sprintf('%.2f MiB/s', $bytes / 1048576 / $median) : '';
    printf "%-19s %13s %10.4f ms  [%s]\n", $name, $rate, $median * 1000,
        join(' ', map { sprintf '%.4f', $_ * 1000 } @times);
    return $median;
}

my sub https () {
    require HTTP::Tiny;
    die "Put the HTTP::Tiny fork first in PERL5LIB\n" unless HTTP::Tiny->can('SSL_backend');
    require Perl::Standalone::TLS::Wire;
    require './t/lib/Loopback.pm';
    my $server = Loopback->start($fixture);
    my $url = $server->url;
    my $peer = {peer => '127.0.0.1'};
    my @cases = (
        ['short', '', 0],
        ['10 MiB / 4 KiB', '10m', 10240],
        ['10 MiB / 16 KiB', '10m-16k', 10240],
    );
    if (($size // '') eq 'sizes') {
        @cases = (['1 KiB', '1k', 1], ['16 KiB', '16k', 16], ['100 KiB', '100k', 100],
            ['1 MiB', '1m', 1024], $cases[1]);
    } elsif (defined $size) {
        @cases = ($cases[$size eq 'short' ? 0 : $size eq '4' ? 1 : 2]);
    } elsif ($download) {
        shift @cases;
    }
    my ($dir, $file);
    if ($mirror) {
        require File::Temp;
        require File::Spec;
        $dir = File::Temp->newdir;
        $file = File::Spec->catfile($dir, 'download.bin');
        say 'HTTP::Tiny mirror to a temporary file (including close and rename)';
    }
    my %times;
    for my $case (
        (map { ['Perl::Standalone::TLS', $_] } $download ? (0x1301) : @suites),
        $no_reference ? () : (['IO::Socket::SSL', 0x1301]),
    ) {
        my ($backend, $id) = $case->@*;
        my $suite = cipher_suite($id)->{name};
        my $name = $experiment && $backend eq 'Perl::Standalone::TLS' ? $experiment : $backend;
        say "$name $suite";
        # As in t/loopback.t, restrict only this process's ClientHello.
        no warnings qw(once redefine);
        local *Perl::Standalone::TLS::Wire::offered_suites = sub () { return $id };
        my $options = {SSL_ca_file => $server->ca_file};
        $options->{SSL_ciphersuites} = $suite if $backend eq 'IO::Socket::SSL';
        my $client = sub {
            return HTTP::Tiny->new(
                SSL_backend => $backend, SSL_options => $options, verify_SSL => 1,
                proxy => undef, http_proxy => undef, https_proxy => undef, timeout => 120,
            );
        };
        for my $response (@cases) {
            my ($label, $path, $kib) = $response->@*;
            my $short = !$kib;
            my $target = $url . $path;
            my $body = pack('C*', 0 .. 255) x ($kib * 4);
            my $bytes = length $body;
            my $http = $client->();
            # mirror modifies the options hash and can issue conditional
            # requests for an existing destination. Use a fresh one each time.
            my $fetch = $mirror ? sub { $http->mirror($target, $file, { %$peer }) }
                                : sub { $http->get($target, $peer) };
            my $check = sub ($res) {
                die $res->{content} unless $res->{status} == 200;
                die "Wrong cipher suite" unless $res->{headers}{'x-cipher-suite'} eq $suite;
                if ($mirror) {
                    open my $fh, '<:raw', $file or die "Open download: $!";
                    local $/;
                    die "Wrong file content" unless <$fh> eq $body;
                    close $fh or die "Close download: $!";
                    unlink $file or die "Remove download: $!";
                    return;
                }
                die "Wrong response" unless $short ? $res->{content} =~ /\ATLSv1\.3 localhost \d+\n\z/
                    : $res->{content} eq $body;
            };
            # Keep client creation and the previous connection's teardown
            # outside the first GET. Start the reuse run on a fresh client.
            my $new = measure("new $label", $bytes, 1, $fetch, sub ($res) {
                $check->($res);
                $http = $client->();
            });
            # The fixture embeds a monotonically increasing connection ID
            # in /. Check it at both ends without adding GETs between runs.
            my $first = $http->get($url, $peer);
            die "Cannot establish connection" unless $first->{success};
            my $reuse = measure("reuse $label", $bytes, 1, $fetch, $check);
            my $last = $http->get($url, $peer);
            die "Connection changed" unless $last->{success} && $last->{content} eq $first->{content};
            if ($download) {
                if ($backend eq 'Perl::Standalone::TLS') {
                    $times{$path} = [$new, $reuse];
                } else {
                    printf "Time ratio to IO::Socket::SSL ($label)  new %.2fx  reuse %.2fx\n",
                        $times{$path}[0] / $new, $times{$path}[1] / $reuse;
                }
            }
        }
    }
}

if ($experiment) {
    # Keep the checkout-only backend local to this benchmark. HTTP::Tiny
    # continues to handle trust, deadlines and connection reuse as usual.
    if ($mode eq 'ktls') {
        require Perl::Standalone::TLS::KTLS;
    } else {
        require Perl::Standalone::TLS::Parallel;
        my $start = time;
        Perl::Standalone::TLS::Parallel->start($workers);
        printf "Started %d workers in %.4f ms before the HTTP measurements\n",
            $workers, (time - $start) * 1000;
    }
    my $connect = \&Perl::Standalone::TLS::connect;
    no warnings 'redefine';
    local *Perl::Standalone::TLS::connect = sub ($class, %args) {
        local *Perl::Standalone::TLS::connect = $connect;
        return $experiment->connect(%args);
    };
    https();
    exit;
}
if ($mode eq 'https' || $download) {
    https();
    exit;
}

# Use fixed synthetic vectors, including the inner application content type.
# Check each timed seal by opening its result outside the timed section.
my @sizes = defined($size) ? ($size) : (65, 1025, 4097, 16385);
for my $id (@suites) {
    my $suite = cipher_suite($id);
    say $suite->{name};
    my $key = pack 'C*', 0 .. $suite->{key_size} - 1;
    my ($seal, $open) = $suite->@{qw(seal open)};
    my @records;
    my $mixed = '';
    for my $len (@sizes) {
        my $plain = chr(@records + 1) x ($len - 1) . "\x17";
        my $nonce = pack 'x8N', $len;
        my $aad = pack 'Cnn', 23, 0x0303, $len + 16;
        my $sealed = $seal->($key, $nonce, $aad, $plain);
        my $check = sub ($result) { die "Wrong plaintext" unless $result eq $plain };
        measure("seal $len bytes", $len, 512, sub { $seal->($key, $nonce, $aad, $plain) },
            sub ($result) { $check->($open->($key, $nonce, $aad, $result)) });
        measure("open $len bytes", $len, 512, sub { $open->($key, $nonce, $aad, $sealed) }, $check);
        push @records, [$nonce, $aad, $sealed];
        $mixed .= $plain;
    }
    next if defined $size;
    measure('open mixed sizes', length($mixed), 128, sub {
        return join '', map { $open->($key, $_->@*) } @records;
    }, sub ($result) { die "Wrong mixed output" unless $result eq $mixed });
}
