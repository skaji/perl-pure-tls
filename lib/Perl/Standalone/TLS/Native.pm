use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::Native;

use Perl::Standalone::Native v0.1.2 ();

# x86 checks CPUID in the image. Apple silicon has AES and PMULL.
# On Linux arm64 use the portable implementation unless the kernel
# advertises all three required features through AT_HWCAP.
my sub hardware () {
    return 1 unless Perl::Standalone::Native::target() eq 'linux-arm64';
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

# Load on first use. A failed load or self-test must never publish an
# untested binding or let the handshake continue.
sub instance ($class, $mode = 'auto') {
    state $instance;
    return $instance if $instance;

    my $dispatch = hardware();
    require Perl::Standalone::TLS::Native::Images;
    my $lib = Perl::Standalone::Native->load(Perl::Standalone::TLS::Native::Images::images(), $mode);
    my $self = bless {
        dispatch => $dispatch,
        p256_public => $lib->function('pptls_p256_public'),
        map { $_ => $lib->function2("pptls_$_") }
            qw(x25519 p256 ecdsa_verify rsa_public chacha_open chacha_seal),
    }, $class;
    # Bind accelerated AES only on hosts that can run it.
    for my $auto (0 .. $dispatch) {
        my $suffix = $auto ? '' : '_portable';
        for my $bytes (16, 32) {
            my $name = 'pptls_aes' . (8 * $bytes);
            $self->{aes}[$auto]{$bytes} = {
                open => $lib->function2("${name}_open$suffix"),
                seal => $lib->function2("${name}_seal$suffix"),
            };
        }
    }
    $self->self_test;
    return $instance = $self;
}

my sub record ($self, $algorithm, $seal, $key, $nonce, $header, $data) {
    for ($key, $nonce, $header, $data) {
        die "$algorithm requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
    die "Invalid $algorithm nonce or header" unless length($nonce) == 12 && length($header) == 5;
    my $size = length($data) - ($seal ? 0 : 16);
    die "Invalid $algorithm record size" unless $size >= 0 && $size <= 16385;
    my $call;
    if ($algorithm eq 'AES-GCM') {
        die "Invalid AES-GCM key" unless length($key) == 16 || length($key) == 32;
        $call = $self->{aes}[$self->{dispatch}]{length($key)}{$seal ? 'seal' : 'open'};
    } else {
        die "Invalid ChaCha20-Poly1305 key" unless length($key) == 32;
        $call = $self->{$seal ? 'chacha_seal' : 'chacha_open'};
    }
    my $result = $call->($key . $nonce . $header, $data);
    die($seal ? "$algorithm encryption failed" : "$algorithm authentication failed") unless defined $result;
    die "Invalid $algorithm result length" unless length($result) == $size + ($seal ? 16 : 0);
    return $result;
}

sub open ($self, @args)        { return record($self, 'AES-GCM', 0, @args) }
sub seal ($self, @args)        { return record($self, 'AES-GCM', 1, @args) }
sub chacha_open ($self, @args) { return record($self, 'ChaCha20-Poly1305', 0, @args) }
sub chacha_seal ($self, @args) { return record($self, 'ChaCha20-Poly1305', 1, @args) }

sub x25519_public ($self, $private) {
    return $self->x25519($private, "\x09" . "\0" x 31);
}

sub x25519 ($self, $private, $peer) {
    for ($private, $peer) {
        die "X25519 requires 32-byte keys" unless defined && !ref && !utf8::is_utf8($_) && length == 32;
    }
    my $secret = $self->{x25519}->($private, $peer);
    die "All-zero X25519 shared secret" unless defined $secret;
    die "Invalid X25519 result length" unless length($secret) == 32;
    return $secret;
}

sub p256_public ($self, $private) {
    die "Expected a 32-byte P-256 scalar" unless defined($private) && !ref($private)
        && !utf8::is_utf8($private) && length($private) == 32;
    my $point = $self->{p256_public}->($private);
    die "Invalid P-256 public key" unless defined($point) && length($point) == 65 && ord($point) == 4;
    return $point;
}

sub p256 ($self, $private, $peer) {
    for ($private, $peer) {
        die "P-256 requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
    die "Invalid P-256 key size" unless length($private) == 32 && length($peer) == 65;
    my $secret = $self->{p256}->($private, $peer);
    die "Invalid P-256 shared secret" unless defined($secret) && length($secret) == 32;
    return $secret;
}

sub ecdsa_verify ($self, $point, $signature, $digest) {
    for ($point, $signature, $digest) {
        die "ECDSA requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
    die "Invalid EC point size" unless length($point) == 65 || length($point) == 97;
    die "Invalid ECDSA signature size" unless length($signature) == length($point) - 1;
    die "Invalid ECDSA digest size" unless length($digest) == 32 || length($digest) == 48;
    my $result = $self->{ecdsa_verify}->($point . $signature, $digest);
    die "Invalid ECDSA signature\n" unless defined($result) && $result eq "\x01";
    return 1;
}

sub rsa_public ($self, $exponent, $modulus, $signature) {
    for ($modulus, $signature) {
        die "RSA requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
    die "Invalid RSA signature length" unless length($signature) == length($modulus);
    my $result = $self->{rsa_public}->(pack('N', $exponent) . $modulus, $signature);
    die "Invalid RSA public operation\n" unless defined($result) && length($result) == length($modulus);
    return $result;
}

sub self_test ($self) {
    # RFC 8448 section 3, client close_notify, and the first two
    # alternative-suite records from t/record.t (Node.js).
    for my $case (
        ['open', 'seal', "\1\0\x15", qw(
            17422dda596ed5d9acd890e3c63f5051 5b78923dee08579033e523d8
            1703030013 c9872760655666b74d7ff1153efd6db6d0b0e3
        )],
        ['open', 'seal', "payload\x17", qw(
            6877d022f1c61d24ebb7487c16752d9a4798e40431c75b39320e537c90e23225
            42822531a0fe88648fc09e9f 1703030018 385606507a6cd292f896a0c5291e4646cd0e8fd351493b1b
        )],
        ['chacha_open', 'chacha_seal', "payload\x17", qw(
            2ffbc449e87844051c7768f61ffd8ad070830f01ec2c520ef65f08e8296dffa0
            2f41c846a431a163814bcd71 1703030018 c2cf12926814def66b26eb9ed8de5c7a40e1ec1d5d7e6c7d
        )],
    ) {
        my ($open, $seal, $plain, @hex) = $case->@*;
        my ($key, $nonce, $header, $sealed) = map { pack 'H*', $_ } @hex;
        die "Native record self-test failed" unless $self->$open($key, $nonce, $header, $sealed) eq $plain
            && $self->$seal($key, $nonce, $header, $plain) eq $sealed;
        vec($sealed, length($sealed) - 1, 8) ^= 1;
        local $@;
        eval { $self->$open($key, $nonce, $header, $sealed) };
        die "Native authentication self-test failed" unless $@ =~ /authentication failed/;
    }
    # RFC 7748 section 5.2, one iteration.
    my $base = "\x09" . "\0" x 31;
    die "Native X25519 self-test failed" unless $self->x25519($base, $base)
        eq pack('H*', '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079');
}

1;
