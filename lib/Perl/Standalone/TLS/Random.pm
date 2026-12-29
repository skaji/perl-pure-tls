use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::Random;

use Errno qw(EINTR);

my sub windows_bytes ($size) {
    require Win32;
    require Win32::API;
    my $system = Win32::GetFolderPath(Win32::CSIDL_SYSTEM())
        or die "Cannot locate the Windows system directory";
    # BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG. NTSTATUS is 32 bits.
    my $rng = Win32::API->new("$system\\bcrypt.dll", 'BCryptGenRandom', 'NPII', 'I')
        or die "Cannot load BCryptGenRandom: $^E";
    my $buf = "\0" x $size;
    my $status = $rng->Call(0, $buf, $size, 2); # BCRYPT_USE_SYSTEM_PREFERRED_RNG
    die "BCryptGenRandom failed" unless defined($status) && $status == 0;
    return $buf;
}

sub bytes ($size) {
    die "Invalid random byte count"
        unless defined($size) && !ref($size) && $size =~ /\A[0-9]+\z/ && $size <= 65536;
    return '' if $size == 0;
    return windows_bytes($size) if $^O eq 'MSWin32';

    open my $fh, '<:raw', '/dev/urandom' or die "Cannot open /dev/urandom: $!";
    my $buf = '';
    while (length($buf) < $size) {
        my $n = sysread($fh, $buf, $size - length($buf), length($buf));
        next if !defined($n) && $! == EINTR;
        die "Cannot read /dev/urandom" unless $n;
    }
    return $buf;
}

1;
