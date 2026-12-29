use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Config;
use Time::HiRes qw(time);
use Perl::Pure::TLS::ChaCha20Poly1305 ();

# Run from the repository root with perl -Ilib. Add the HTTP::Tiny fork
# to @INC and pass "https" for the optional loopback download.
my $mode = shift // 'all';
my $runs = shift // 5;
die "Usage: $0 [all|block|crypt|sizes|poly1305|open|https] [runs]\n"
    unless $mode =~ /\A(?:all|block|crypt|sizes|poly1305|open|https)\z/ && $runs =~ /\A[1-9][0-9]*\z/ && !@ARGV;
$| = 1;
say "Perl $^V ($Config{archname}, IV $Config{ivsize} bytes), median of $runs";

my sub measure ($name, $bytes, $work, $check) {
    my @elapsed;
    for (0 .. $runs) {
        my $start = time;
        my $result = $work->();
        my $seconds = time - $start;
        $check->($result);
        push @elapsed, $seconds if $_;
    }
    my @sorted = sort { $a <=> $b } @elapsed;
    my $median = ($sorted[int($runs / 2)] + $sorted[int(($runs - 1) / 2)]) / 2;
    printf "%-18s %8.3f MiB/s  %9.3f ms  [%s]\n", $name, $bytes / 1048576 / $median,
        1000 * $median, join(' ', map { sprintf '%.3f', 1000 * $_ } @elapsed);
}

if ($mode eq 'https') {
    require Perl::Pure::TLS::Native;
    Perl::Pure::TLS::Native->disable;
    require HTTP::Tiny;
    die "Put the HTTP::Tiny fork first in PERL5LIB\n" unless HTTP::Tiny->can('SSL_backend');
    require './t/lib/Loopback.pm';
    my $server = Loopback->start;
    my $body = pack('C*', 0 .. 255) x 40960;
    my $peer = {peer => '127.0.0.1'};
    for my $backend ('Perl::Pure::TLS', 'IO::Socket::SSL') {
        my $http = HTTP::Tiny->new(
            ($backend eq 'Perl::Pure::TLS' ? (SSL_backend => $backend) : ()),
            SSL_options => {SSL_ca_file => $server->ca_file}, verify_SSL => 1,
            proxy => undef, http_proxy => undef, https_proxy => undef, timeout => 120,
        );
        my $url = $server->url;
        my $first = $http->get($url, $peer);
        die $first->{content} unless $first->{success};
        my $suite = $first->{headers}{'x-cipher-suite'};
        say "$backend negotiated $suite";
        measure($backend, length($body), sub { $http->get($url . '10m', $peer) }, sub ($res) {
            die "Download failed" unless $res->{status} == 200 && $res->{content} eq $body;
            die "Connection changed" unless $http->get($url, $peer)->{content} eq $first->{content};
        });
    }
    exit;
}

my $key = pack 'C*', 0 .. 31;
my $nonce = pack 'V3', 1, 2, 3;
my $state = [unpack 'V16', 'expand 32-byte k' . $key . ("\0" x 4) . $nonce];
my $plain = "\0" x 4096;
my $aad = "12345";
my $sealed = Perl::Pure::TLS::ChaCha20Poly1305::seal($key, $nonce, $aad, $plain);
my $records = 64;
my $bytes = length($plain) * $records;
if ($mode eq 'all' || $mode eq 'block') {
    my $last = $bytes / 64;
    # Node.js crypto.createCipheriv('chacha20', key, counterLE || nonce),
    # counter 4096, applied to 64 zero bytes.
    my $expected = pack 'H*', join '', qw(
        42b5d23b111fbca1a414eb4f537d395999607e7d5dbf9a03f4c29a8ddbeb06b5
        14ba9c289e7f4fb8634dea25c52f48b79ccdc5881f9a91d8c77e36167cb231b1
    );
    measure('block', $bytes, sub {
        my $out;
        $out = Perl::Pure::TLS::ChaCha20Poly1305::_block($state, $_) for 1 .. $last;
        return $out;
    }, sub ($out) { die "Bad block" unless $out eq $expected });
}
if ($mode eq 'all' || $mode eq 'crypt' || $mode eq 'sizes') {
    my @sizes = $mode eq 'sizes' ? (64, 1024, 1984, 1985, 2048, 4096, 4097, 8192, 16384, 16624) : (4096);
    # Check the batched stream against consecutive scalar blocks.
    my $expected = join '', map {
        Perl::Pure::TLS::ChaCha20Poly1305::_block($state, $_)
    } 1 .. int(($sizes[-1] + 63) / 64);
    for my $size (@sizes) {
        my $input = "\0" x $size;
        my $count = int($bytes / $size);
        my $name = $mode eq 'sizes' ? "crypt $size" : 'crypt';
        measure($name, $size * $count, sub {
            my $out;
            $out = Perl::Pure::TLS::ChaCha20Poly1305::_crypt($state, $input) for 1 .. $count;
            return $out;
        }, sub ($out) { die "Bad stream" unless $out eq substr($expected, 0, $size) });
    }
}
if ($mode eq 'all' || $mode eq 'poly1305') {
    # Fixed synthetic messages. Each key is used for just one test vector.
    my $pattern = pack 'C*', 0 .. 255;
    for my $case (
        [   16, 'a2291a363def0b53845fa4125e4db545'],
        [   64, 'ec478e3080abb4e797340d66edaea83b'],
        [ 1024, '4e4bd856d954e66c498adfc0c26270e8'],
        [ 4096, '13497a48cf6ce3aa337d30121037f144'],
        [16384, 'ec36c1737483ed4d4ccaa251a13b3096'],
    ) {
        my ($size, $hex) = $case->@*;
        my $message = substr($pattern x 64, 0, $size);
        my $poly_key = pack 'C28V', 0 .. 27, $size;
        my $count = $bytes / $size;
        measure("poly1305 $size", $bytes, sub {
            my $out;
            $out = Perl::Pure::TLS::ChaCha20Poly1305::_poly1305($poly_key, $message) for 1 .. $count;
            return $out;
        }, sub ($out) { die "Bad tag" unless unpack('H*', $out) eq $hex });
    }
}
if ($mode eq 'all' || $mode eq 'open') {
    measure('open', $bytes, sub {
        my $out;
        $out = Perl::Pure::TLS::ChaCha20Poly1305::open($key, $nonce, $aad, $sealed) for 1 .. $records;
        return $out;
    }, sub ($out) { die "Bad plaintext" unless $out eq $plain });
}
