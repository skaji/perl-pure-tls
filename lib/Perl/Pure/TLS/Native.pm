use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Native;

my $backend;
sub backend () { return $backend }

# Opt in once, before connecting. Publish only after all self-tests pass.
sub enable ($class, $mode = 'auto') {
    require Perl::Pure::TLS::Native::Crypto;
    my $crypto = Perl::Pure::TLS::Native::Crypto->new($mode);
    # RFC 8448 section 3, client's close_notify (application sequence 1).
    my @record = map { pack 'H*', $_ } qw(
        17422dda596ed5d9acd890e3c63f5051 5b78923dee08579033e523d8
        1703030013 c9872760655666b74d7ff1153efd6db6d0b0e3
    );
    die "Native AES-GCM self-test failed" unless $crypto->open(@record) eq "\1\0\x15"
        && $crypto->seal(@record[0..2], "\1\0\x15") eq $record[3];
    # RFC 7748 section 5.2, one iteration.
    my $base = "\x09" . "\0" x 31;
    die "Native X25519 self-test failed" unless $crypto->x25519($base, $base)
        eq pack('H*', '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079');
    $backend = $crypto;
    return 1;
}

# Only catch errors during setup. An authentication error always propagates.
sub try_enable ($class, $mode = 'auto') {
    local $@;
    return !!eval { $class->enable($mode) };
}

1;
