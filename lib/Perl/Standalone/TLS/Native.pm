use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::Native;

use Perl::Standalone::Native v0.2.0 ();

sub instance ($class, $mode = 'auto') {
    state $instance;
    return $instance if $instance;

    my $lib = Perl::Standalone::Native->load('Perl::Standalone::TLS::Native::Images', $mode);
    my $self = bless { invoke => $lib->function2('pptls_v1') }, $class;
    die "Invalid TLS startup response" if length $self->call('V');
    return $instance = $self;
}

sub call ($self, $command, $data = '') {
    my $reply = $self->{invoke}->($command, $data);
    die "Native TLS call failed\n" unless defined($reply) && length $reply;
    my $status = ord substr($reply, 0, 1, '');
    die "$reply\n" if $status;
    return $reply;
}

1;
