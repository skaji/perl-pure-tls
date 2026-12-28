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
    # KeyUpdate replaces this object, including the direction's
    # expanded keys and any lazily built authentication tables.
    my $key = expand_label($secret, 'key', '', $suite->{key_size});
    return bless {
        suite  => $suite,
        secret => $secret,
        key    => $suite->{prepare} ? $suite->{prepare}->($key) : $key,
        iv     => expand_label($secret, 'iv', '', 12),
        seq    => 0,
        high   => 0,
    }, $class;
}

sub update ($self) {
    return __PACKAGE__->new(expand_label($self->{secret}, 'traffic upd'), $self->{suite});
}

# RFC 9846 sections 5.3 and 5.5. Reserve the last outgoing record for
# KeyUpdate. Do not impose our sending policy on the peer.
use constant SEND_LIMIT => 1 << 24;
sub needs_update ($self) { return $self->{seq} >= SEND_LIMIT - 1 }

my sub nonce ($self) {
    # Two words keep all 64 sequence bits exact on 32-bit Perls.
    die "TLS record sequence exhausted" if $self->{high} > 0xffffffff;
    my $nonce = $self->{iv} ^. pack('x4NN', $self->{high}, $self->{seq});
    if ($self->{seq} == 0xffffffff) {
        $self->{seq} = 0;
        ++$self->{high};
    } else {
        ++$self->{seq};
    }
    return $nonce;
}

sub seal ($self, $type, $bytes) {
    die "TLS plaintext too long" if length($bytes) > 16384;
    die "TLS traffic key exhausted" if $self->{high} || $self->{seq} >= SEND_LIMIT;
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
