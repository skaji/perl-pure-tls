use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use experimental qw(bitwise);
use Config;
use Getopt::Long qw(GetOptions);
use Time::HiRes qw(time);
use Perl::Pure::TLS::CipherSuite qw(cipher_suite);

# Run from the checkout root. The raw and https modes also work with
# pre-optimization modules on the library path.
my ($mirror, $fixture, $native, $no_reference);
GetOptions('file' => \$mirror, 'fixture=s' => \$fixture, 'native' => \$native,
    'no-reference' => \$no_reference) or die "Invalid benchmark options\n";
my $mode = shift // 'all';
my $runs = shift // 5;
my $size = shift;
my $experiment = $mode eq 'ktls' ? 'Perl::Pure::TLS::KTLS'
               : $mode eq 'workers' ? 'Perl::Pure::TLS::Parallel' : undef;
my $workers = $mode eq 'workers' ? shift // 8 : undef;
my $download = $mode eq 'download' || defined $experiment;
die "Usage: $0 [all|raw|records|stages] [runs] [bytes]\n"
  . "       $0 batches [runs]\n"
  . "       $0 https [runs] [short|4|16|sizes]\n"
  . "       $0 download|ktls [runs] [short|4|16] [--file]\n"
  . "       Add --native to records or download to require native acceleration.\n"
  . "       Add --no-reference to download to omit IO::Socket::SSL.\n"
  . "       $0 workers [runs] [both|4|16] [workers] [--file]\n"
  . "       Use --fixture PATH for a prebuilt HTTPS server.\n"
  . "       $0 memory [contexts] [bytes]\n"
    unless !@ARGV && $mode =~ /\A(?:all|raw|records|stages|batches|https|download|ktls|workers|memory)\z/
        && ($mode ne 'batches' || !defined $size)
        && (!$no_reference || $mode eq 'download')
        && (!$native || $mode eq 'download' || $mode eq 'records')
        && (!$mirror || ($download && ($size // '') ne 'short'))
        && (!defined($fixture) || $download || $mode eq 'https')
        && $runs =~ /\A(?:0|[1-9][0-9]*)\z/ && ($runs || $mode eq 'memory')
        && (!defined($size) || ($mode eq 'workers' ? $size =~ /\A(?:both|4|16)\z/
            : $mode eq 'https' && $size eq 'sizes' ? 1
            : $mode eq 'https' || $download ? $size =~ /\A(?:short|4|16)\z/
            : $size =~ /\A[1-9][0-9]*\z/ && $size <= ($native ? 16385 : 16624)));

undef $size if $mode eq 'workers' && ($size // '') eq 'both';
$| = 1;
say "Perl $^V ($Config{archname}, IV $Config{ivsize} bytes)";

# Each row reports a median per operation, discarding a full warm-up
# sample. Check the last result of each batch outside the timed section.
my sub measure ($name, $bytes, $count, $work, $check, $prepare = undef) {
    my @times;
    for my $run (0 .. $runs) {
        $prepare->() if $prepare;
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
    require Perl::Pure::TLS::Wire;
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
        ['Perl::Pure::TLS', 0x1301],
        $download ? () : (['Perl::Pure::TLS', 0x1303]),
        $no_reference ? () : (['IO::Socket::SSL', 0x1301]),
    ) {
        my ($backend, $id) = $case->@*;
        my $suite = cipher_suite($id)->{name};
        my $name = $experiment && $backend eq 'Perl::Pure::TLS' ? $experiment : $backend;
        say "$name $suite";
        # As in t/loopback.t, restrict only this process's ClientHello.
        no warnings qw(once redefine);
        local *Perl::Pure::TLS::Wire::offered_suites = sub () { return $id };
        my $options = {SSL_ca_file => $server->ca_file};
        $options->{SSL_ciphersuites} = $suite if $backend eq 'IO::Socket::SSL';
        my $client = sub {
            return HTTP::Tiny->new(
                SSL_backend => $backend, SSL_options => $options, verify_SSL => 1,
                proxy => undef, http_proxy => undef, https_proxy => undef, timeout => 120,
            );
        };
        for my $response (@cases) {
            my ($label, $path, $kib) = @$response;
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
                if ($backend eq 'Perl::Pure::TLS') {
                    $times{$path} = [$new, $reuse];
                } else {
                    printf "Time ratio to IO::Socket::SSL ($label)  new %.2fx  reuse %.2fx\n",
                        $times{$path}[0] / $new, $times{$path}[1] / $reuse;
                }
            }
        }
    }
}

my $aes = cipher_suite(0x1301);
my $cha = cipher_suite(0x1303);
my $class = 'Perl::Pure::TLS::AESGCM';

if ($mode eq 'memory') {
    # Compare peak RSS with zero contexts using /usr/bin/time -l (macOS)
    # or -v (Linux). Each traffic direction has its own key and context.
    $size //= 16385;
    my @live;
    for my $i (1 .. $runs) {
        my $ctx = $class->new(pack('x12N', $i));
        my $aad = pack('Cnn', 23, 0x0303, $size + 16);
        $ctx->seal(pack('x8N', $_), $aad, "\0" x $size) for 1 .. 16;
        push @live, $ctx;
    }
    say scalar(@live) . " live contexts at $size bytes";
    exit;
}

say "Median of $runs samples";
if ($native) {
    my $start = time;
    require Perl::Pure::TLS::Native;
    Perl::Pure::TLS::Native->enable;
    printf "Native TLS records and X25519 enabled in %.2f ms\n", (time - $start) * 1000;
    # Select the suites after initialization, as a real connection would.
    ($aes, $cha) = map { cipher_suite($_) } 0x1301, 0x1303;
} elsif (Perl::Pure::TLS::Native->can('disable')) {
    # Also support earlier checkouts without automatic acceleration.
    Perl::Pure::TLS::Native->disable;
}
if ($experiment) {
    # Keep the checkout-only backend local to this benchmark. HTTP::Tiny
    # continues to handle trust, deadlines and connection reuse as usual.
    if ($mode eq 'ktls') {
        require Perl::Pure::TLS::KTLS;
    } else {
        require Perl::Pure::TLS::Parallel;
        my $start = time;
        Perl::Pure::TLS::Parallel->start($workers);
        printf "Started %d workers in %.4f ms before the HTTP measurements\n",
            $workers, (time - $start) * 1000;
    }
    my $connect = \&Perl::Pure::TLS::connect;
    no warnings 'redefine';
    local *Perl::Pure::TLS::connect = sub ($class, %args) {
        local *Perl::Pure::TLS::connect = $connect;
        return $experiment->connect(%args);
    };
    https();
    exit;
}
if ($mode eq 'https' || $download) {
    https();
    exit;
}

if ($mode eq 'batches') {
    require Perl::Pure::TLS::Record;
    for my $length (4096, 16384) {
        my $secret = 's' x 32;
        my $writer = Perl::Pure::TLS::Record->new($secret);
        my @plain = map { chr($_) x $length } 1 .. 8;
        my @wire = map { $writer->seal(23, $_) } @plain;
        for my $count (1, 2, 4, 8) {
            next if $count == 8 && $length > 4096;
            my $reader = Perl::Pure::TLS::Record->new($secret);
            my $wire = join '', @wire[0 .. $count - 1];
            my $expected = join '', @plain[0 .. $count - 1];
            my $work = sub {
                # Replay the same fixed benchmark input under a warmed key.
                $reader->{seq} = 0;
                return ($reader->open(substr($wire, 0, 5), substr($wire, 5)))[1] if $count == 1;
                my ($used, $data) = $reader->_open_batch($wire, $length + 17);
                die "Incomplete batch" unless $used && $used == length $wire;
                return $data;
            };
            $work->() for 1 .. 9;
            measure("$count x $length bytes", length($expected), 32 / $count, $work,
                sub ($data) { die "Wrong batch plaintext" unless $data eq $expected });
        }
    }
    exit;
}

my $key = pack 'C*', 0 .. 15;
my $cha_key = pack 'C*', 0 .. 31;
my @sizes = defined($size) ? ($size) : (65, 1025, 4097, 16385);
my $stages = $mode eq 'all' || $mode eq 'stages';
if ($stages) {
    measure('AES new', 0, 16, sub { $class->new($key) }, sub ($ctx) { die unless $ctx->isa($class) });
}

# Repeat fixed synthetic vectors. The all-zero plaintext exposes the
# keystream directly so we can check the two stages against a whole record.
for my $len (@sizes) {
    say "$len bytes";
    my $plain = "\0" x $len;
    my $nonce = pack 'x8N', $len;
    my $aad = pack 'Cnn', 23, 0x0303, $len + 16;
    my $sealed = $aes->{seal}->($key, $nonce, $aad, $plain);
    my $check_plain = sub ($result) { die "Wrong plaintext" unless $result eq $plain };
    my $check_sealed = sub ($result) { die "Wrong ciphertext or tag" unless $result eq $sealed };
    if ($mode eq 'raw' || $mode eq 'all') {
        measure('AES raw seal', $len, 4, sub { $aes->{seal}->($key, $nonce, $aad, $plain) }, $check_sealed);
        measure('AES raw open', $len, 4, sub { $aes->{open}->($key, $nonce, $aad, $sealed) }, $check_plain);
        next if $mode eq 'raw';
    }
    my $ctx = $aes->{prepare} ? $aes->{prepare}->($key) : $key;
    my $count = $native ? 512 : $len <= 4097 ? 32 : 8;
    $aes->{open}->($ctx, $nonce, $aad, $sealed) for 1 .. 9;
    if ($stages) {
        measure('AES first open', $len, 1, sub { $class->new($key)->open($nonce, $aad, $sealed) }, $check_plain);
        # Measure the two deferred GHASH setup thresholds separately.
        for my $at (4, 9) {
            my $fresh;
            measure("AES open #$at", $len, 1, sub { $fresh->open($nonce, $aad, $sealed) }, $check_plain, sub {
                $fresh = $class->new($key);
                $fresh->open($nonce, $aad, $sealed) for 1 .. $at - 1;
            });
        }
        my $ciphertext = substr($sealed, 0, -16);
        my ($mask) = $ctx->_material($nonce, $len);
        my $hash = substr($sealed, -16) ^. $mask;
        measure('AES counters', $len, $count, sub {
            my ($tag_mask, $stream) = $ctx->_material($nonce, $len);
            return $stream;
        }, sub ($result) { die "Wrong keystream" unless $result eq $ciphertext });
        measure('AES GHASH', $len, $count, sub { $ctx->_ghash($aad, $ciphertext) },
            sub ($result) { die "Wrong GHASH" unless $result eq $hash });
    }
    if ($mode eq 'records' || $mode eq 'all') {
        my $other = $cha->{seal}->($cha_key, $nonce, $aad, $plain);
        measure('AES warm seal', $len, $count, sub { $aes->{seal}->($ctx, $nonce, $aad, $plain) }, $check_sealed);
        measure('AES warm open', $len, $count, sub { $aes->{open}->($ctx, $nonce, $aad, $sealed) }, $check_plain);
        measure('ChaCha20-Poly1305', $len, $count,
            sub { $cha->{open}->($cha_key, $nonce, $aad, $other) }, $check_plain);
    }
}

# Mix sizes under one key so shorter records also use the suffix of
# the largest GHASH table. Each operation opens the entire sequence.
if (!defined($size) && ($mode eq 'records' || $mode eq 'all')) {
    my $total = 0;
    $total += $_ for @sizes;
    say "Mixed lengths (@sizes bytes)";
    for my $case ([$aes, $key], [$cha, $cha_key]) {
        my ($suite, $raw) = $case->@*;
        my $ctx = $suite->{prepare} ? $suite->{prepare}->($raw) : $raw;
        my @records;
        for my $len (@sizes) {
            my $nonce = pack 'x8N', $len;
            my $aad = pack 'Cnn', 23, 0x0303, $len + 16;
            push @records, [$nonce, $aad, $suite->{seal}->($raw, $nonce, $aad, "\0" x $len)];
        }
        measure($suite == $aes ? 'AES mixed open' : 'ChaCha mixed open', $total, $native ? 128 : 8, sub {
            return join '', map { $suite->{open}->($ctx, $_->@*) } @records;
        }, sub ($result) { die "Wrong mixed output" unless $result eq "\0" x $total });
    }
}
