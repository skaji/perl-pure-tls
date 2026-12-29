use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Cwd qw(getcwd);
use File::Copy qw(copy);
use File::Temp;
use IPC::Open3 qw(open3);
use lib 't/lib';
use Loopback;

plan skip_all => 'Set PURE_TLS_TEST_NATIVE=1 to test the fatpacked script'
    unless $ENV{PURE_TLS_TEST_NATIVE};
plan skip_all => 'Build native-get.pl first' unless -f 'native-build/native-get.pl';
my $server = Loopback->start($ENV{PURE_TLS_FIXTURE});
my $cwd = getcwd();
my $dir = File::Temp->newdir;
my $script = "$dir/native-get.pl";
copy('native-build/native-get.pl', $script) or die "Copy script: $!";

# Restrict Unix to core. Strawberry Perl supplies Win32::API for entropy.
# Keep the guard outside the directory containing the standalone script.
my $guard = File::Temp->newdir;
open my $fh, '>', "$guard/CoreOnly.pm" or die "Create guard: $!";
print {$fh} <<'GUARD';
package CoreOnly;
use Config ();
@INC = @Config::Config{qw(archlibexp privlibexp)} unless $^O eq 'MSWin32';
sub import {
    return unless $_[1];
    if ($^O eq 'MSWin32') {
        *Config::Config = { %Config::Config, archname => 'unsupported' };
        return;
    }
    require POSIX;
    my @fields = POSIX::uname();
    $fields[4] = 'unsupported';
    *POSIX::uname = sub { @fields };
}
1;
GUARD
close $fh or die "Write guard: $!";

my sub get ($mode, $url, $unsupported = 0) {
    my @options = $mode eq '--native' ? ("-I$guard", '-MCoreOnly') : ();
    @options = ("-I$guard", '-MCoreOnly=unsupported') if $unsupported;
    my @args = ($mode ? ($mode) : (), defined($url) ? ('--peer', '127.0.0.1', $url) : '--check');
    # Send diagnostics to a file so they cannot block a large response.
    my $log = File::Temp->new;
    local %ENV = (PATH => $dir, TMPDIR => $dir, SSL_CERT_FILE => $server->ca_file,
        $^O eq 'MSWin32' ? (SystemRoot => $ENV{SystemRoot}, TEMP => $dir, TMP => $dir) : ());
    chdir $dir or die "Enter script directory: $!";
    my $pid = open3(my $in, my $out, '>&' . fileno($log), $^X, @options, $script, @args);
    chdir $cwd or die "Restore working directory: $!";
    close $in;
    binmode $out, ':raw' or die "Read raw body: $!";
    local $/;
    my $body = <$out> // '';
    close $out;
    waitpid($pid, 0) == $pid or die "Wait for script: $!";
    my $status = $?;
    seek $log, 0, 0 or die "Read diagnostics: $!";
    return ($status, $body, scalar(<$log>) // '');
}

my $expected = pack('C*', 0 .. 255) x 256;
{
    my ($status, $body, $log) = get('--native', undef);
    is $status, 0, 'standalone self-test succeeds' or diag $log;
    is $body, '', 'no response body for the self-test';
    is $server->requests, 0, 'self-test makes no HTTP request';
}
for my $mode ('--native', '--pure', '') {
    my $name = $mode || 'automatic';
    my $backend = $mode eq '--pure' ? 'perl' : 'native';
    my ($status, $body, $log) = get($mode, $server->url . 'large');
    is $status, 0, "$name GET succeeds" or diag $log;
    like $log, qr/^TLS records and X25519: $backend\r?$/m, "$name enables $backend";
    ok $body eq $expected, "$name returns only the 64 KiB binary body";
}

my $before = $server->requests;
is $before, 3, 'one verified request per mode';
for my $case ('untrusted', 'wrong-host') {
    my ($status, $body, $log) = get('--native', $server->url($case));
    ok $status && !($status & 127), "reject $case without crashing";
    # The untrusted peer's alternative root can fail RSA validation
    # before the chain builder reaches an untrusted certificate.
    my $reason = $case eq 'wrong-host' ? qr/hostname/i : qr/certificate|signature/i;
    like $log, $reason, "report $case verification failure";
    is $body, '', "no body for $case";
}
is $server->requests, $before, 'no HTTP requests after failed verification';

{
    my ($status, $body, $log) = get('--native', $server->url, 1);
    ok $status && !($status & 127), 'required native mode fails on an unsupported target';
    like $log, qr/Unsupported native (?:CPU|Perl ABI)/, 'identify the startup failure';
    is $body, '', 'no data on startup failure';
    is $server->requests, $before, 'required native mode does not silently retry';
    ($status, $body, $log) = get('', $server->url . 'large', 1);
    is $status, 0, 'automatic mode works on an unsupported target' or diag $log;
    like $log, qr/^TLS records and X25519: perl\r?$/m, 'fall back to Perl at startup';
    ok $body eq $expected, 'fallback returns the same binary body';
}

opendir my $dh, $dir or die "Read script directory: $!";
is_deeply [grep { $_ ne '.' && $_ ne '..' } readdir $dh], ['native-get.pl'],
    'leave the standalone script directory unchanged';
closedir $dh;
done_testing;
