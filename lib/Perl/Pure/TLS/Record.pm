use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Record;

use experimental qw(bitwise);
use Perl::Pure::TLS::CipherSuite qw(cipher_suite);
use Perl::Pure::TLS::KeySchedule qw(expand_label);

# One direction, one traffic secret. Never share a sequence number
# between directions or carry it across a change of keys.
sub new ($class, $secret, $suite = cipher_suite(0x1301)) {
    die "Wrong TLS traffic secret length" unless 8 * length($secret) == $suite->{bits};
    return bless {
        suite  => $suite,
        secret => $secret,
        key    => expand_label($secret, 'key', '', $suite->{key_size}),
        iv     => expand_label($secret, 'iv', '', 12),
        seq    => 0,
    }, $class;
}

sub update ($self) {
    return __PACKAGE__->new(expand_label($self->{secret}, 'traffic upd'), $self->{suite});
}

my sub nonce ($self) {
    # Apply the same conservative record limit to all three suites.
    die "TLS traffic key exhausted" if $self->{seq} >= 2**24;
    return $self->{iv} ^. pack('x8N', $self->{seq}++);
}

sub seal ($self, $type, $bytes) {
    die "TLS plaintext too long" if length($bytes) > 16384;
    my $header = pack('Cnn', 23, 0x0303, length($bytes) + 17);
    return $header . $self->{suite}{seal}->(
        $self->{key}, nonce($self), $header, $bytes . chr($type)
    );
}

sub open ($self, $header, $ciphertext) {
    die "Invalid TLS ciphertext length" if length($ciphertext) < 17 || length($ciphertext) > 16401;
    my $inner = $self->{suite}{open}->($self->{key}, nonce($self), $header, $ciphertext);
    my $end = length($inner);
    --$end while $end && !ord(substr($inner, $end - 1, 1));
    substr($inner, $end) = '';
    die "Missing inner TLS content type" unless length $inner;
    my $type = ord chop $inner;
    die "Invalid inner TLS content type" unless $type == 21 || $type == 22 || $type == 23;
    return ($type, $inner);
}

1;
