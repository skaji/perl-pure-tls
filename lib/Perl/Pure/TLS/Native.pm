use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Native;

my ($backend, $selected);
sub backend () { return $backend }

# Resolve the default once, when the first connection needs it. A failed
# probe stays on Perl until the caller explicitly asks to try again.
sub for_connection () {
    __PACKAGE__->try_enable unless $selected;
    return $backend;
}

sub disable ($class) {
    $selected = 1;
    $backend = undef;
    return 1;
}

# Publish only after all self-tests pass.
sub enable ($class, $mode = 'auto') {
    return 1 if $backend;
    $selected = 1;
    require Perl::Pure::TLS::Native::Crypto;
    my $crypto = Perl::Pure::TLS::Native::Crypto->new($mode);
    $crypto->self_test;
    $backend = $crypto;
    return 1;
}

# Only catch errors during setup. An authentication error always propagates.
sub try_enable ($class, $mode = 'auto') {
    local ($@, $!);
    return !!eval { $class->enable($mode) };
}

1;
