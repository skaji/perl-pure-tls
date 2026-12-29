use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Native::Crypto;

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
        'tls', Perl::Pure::TLS::Native::Images::images(), $mode
    );
    return bless { invoke => $invoke, dispatch => $dispatch }, $class;
}

my sub aesgcm ($self, $seal, $key, $nonce, $header, $data) {
    for ($key, $nonce, $header, $data) {
        die "AES-GCM requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
    die "Invalid AES-GCM key, nonce or header" unless (length($key) == 16 || length($key) == 32)
        && length($nonce) == 12 && length($header) == 5;
    my $size = length($data) - ($seal ? 0 : 16);
    die "Invalid AES-GCM record size" unless $size >= 0 && $size <= 16385;
    my $op = ord($self->{dispatch}) + (length($key) == 32 ? 2 : 0) + ($seal ? 4 : 0);
    my $result = $self->{invoke}->(chr($op) . $key . $nonce . $header . $data);
    die($seal ? "AES-GCM encryption failed" : "AES-GCM authentication failed") unless defined $result;
    die "Invalid AES-GCM result length" unless length($result) == $size + ($seal ? 16 : 0);
    return $result;
}

sub open ($self, @args) { return aesgcm($self, 0, @args) }
sub seal ($self, @args) { return aesgcm($self, 1, @args) }

sub x25519 ($self, $private, $peer) {
    for ($private, $peer) {
        die "X25519 requires 32-byte keys" unless defined && !ref && !utf8::is_utf8($_) && length == 32;
    }
    my $secret = $self->{invoke}->("\x08" . $private . $peer);
    die "All-zero X25519 shared secret" unless defined $secret;
    die "Invalid X25519 result length" unless length($secret) == 32;
    return $secret;
}

1;
