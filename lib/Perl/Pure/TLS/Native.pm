use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Native;

my $backend;
sub backend () { return $backend }

# Opt in once, before connecting. Publish only after all self-tests pass.
sub enable ($class, $mode = 'auto') {
    return 1 if $backend;
    require Perl::Pure::TLS::Native::Crypto;
    my $crypto = Perl::Pure::TLS::Native::Crypto->new($mode);
    $crypto->self_test;
    $backend = $crypto;
    return 1;
}

# Only catch errors during setup. An authentication error always propagates.
sub try_enable ($class, $mode = 'auto') {
    local $@;
    return !!eval { $class->enable($mode) };
}

1;
