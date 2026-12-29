use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Native;

use Perl::Pure::TLS::CipherSuite ();

# Opt in once, before connecting. Only future AES-128-GCM readers change.
sub enable ($class, $mode = 'auto') {
    require Perl::Pure::TLS::Native::AESGCM;
    my $aes = Perl::Pure::TLS::Native::AESGCM->new($mode);
    # RFC 8448 section 3, client's close_notify (application sequence 1).
    my @record = map { pack 'H*', $_ } qw(
        17422dda596ed5d9acd890e3c63f5051 5b78923dee08579033e523d8
        1703030013 c9872760655666b74d7ff1153efd6db6d0b0e3
    );
    die "Native AES-GCM self-test failed" unless $aes->open(@record) eq "\1\0\x15";
    $Perl::Pure::TLS::CipherSuite::aes128_open = sub { $aes->open(@_) };
    return 1;
}

# Only catch errors during setup. An authentication error always propagates.
sub try_enable ($class, $mode = 'auto') {
    local $@;
    return !!eval { $class->enable($mode) };
}

1;
