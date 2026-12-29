use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Native::AESGCM;

use Perl::Pure::TLS::Native::Bridge ();

# x86 checks CPUID in the image. Apple silicon has AES and PMULL.
# On Linux arm64 use the portable implementation unless the kernel
# advertises all three required features through AT_HWCAP.
my sub hardware () {
    return 1 unless Perl::Pure::TLS::Native::Bridge::target() eq 'linux-arm64';
    open my $fh, '<:raw', '/proc/self/auxv' or die "Cannot check arm64 CPU features: $!";
    my $features = 0;
    while ((read($fh, my $entry, 16) // 0) == 16) {
        my ($type, $flags) = unpack 'Q<Q<', $entry;
        last unless $type;
        if ($type == 16) {
            $features = $flags;
            last;
        }
    }
    close $fh;
    # The compiler can vectorize even the portable implementation.
    die "Native arm64 requires ASIMD" unless $features & 2;
    return ($features & 0x18) == 0x18 ? 1 : 0; # AES and PMULL
}

sub new ($class, $mode = 'auto') {
    my $dispatch = chr(hardware());
    require Perl::Pure::TLS::Native::Images;
    my $invoke = Perl::Pure::TLS::Native::Bridge->load(
        'receive', Perl::Pure::TLS::Native::Images::images(), $mode
    );
    return bless { invoke => $invoke, dispatch => $dispatch }, $class;
}

sub open ($self, $key, $nonce, $header, $ciphertext) {
    for ($key, $nonce, $header, $ciphertext) {
        die "AES-GCM requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
    die "Invalid AES-128-GCM key, nonce or header"
        unless length($key) == 16 && length($nonce) == 12 && length($header) == 5;
    die "Invalid AES-GCM ciphertext length" unless length($ciphertext) >= 16 && length($ciphertext) <= 16401;
    my $plain = $self->{invoke}->($self->{dispatch} . $key . $nonce . $header . $ciphertext);
    die "AES-GCM authentication failed" unless defined $plain;
    die "Invalid AES-GCM result length" unless length($plain) == length($ciphertext) - 16;
    return $plain;
}

1;
