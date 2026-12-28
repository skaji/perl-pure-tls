use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::KTLS;

# Experimental receive-only Linux kTLS. The handshake, certificate
# verification, all writes and post-handshake state remain in Perl.
use parent 'Perl::Pure::TLS';
use Config;
use Errno qw(EAGAIN EINTR EWOULDBLOCK);
use Perl::Pure::TLS::KeySchedule qw(expand_label);

# Linux UAPI linux/tcp.h, linux/tls.h, asm/socket.h and asm/unistd.h.
use constant {
    SOL_TCP => 6, TCP_ULP => 31, SOL_TLS => 282, TLS_RX => 2,
    TLS_GET_RECORD_TYPE => 2, TLS_1_3_VERSION => 0x0304,
    MSG_CTRUNC => 8, MSG_TRUNC => 32, MSG_EOR => 128,
    DATA_SIZE => 65536, CONTROL_SIZE => 64,
};
my %cipher = (0x1301 => 51, 0x1302 => 52, 0x1303 => 54);
my $recvmsg = $Config{archname} =~ /\Ax86_64-linux(?:-|\z)/ ? 47
            : $Config{archname} =~ /\Aaarch64-linux(?:-|\z)/ ? 212 : undef;

sub supported () {
    return $^O eq 'linux' && defined($recvmsg) && $Config{d_syscall}
        && !grep { $Config{$_} != 8 } qw(ptrsize longsize ivsize sizesize);
}

my sub install ($self, $reader) {
    my $id = $reader->{suite}{id};
    my $algorithm = $cipher{$id} // die "Unsupported kTLS cipher suite";
    die "TLS record sequence exhausted" if $reader->{high} > 0xffffffff;
    my $key = expand_label($reader->{secret}, 'key', '', $reader->{suite}{key_size});
    my $iv = $reader->{iv};
    # Linux uses native unsigned shorts, then a byte string containing
    # the IV, key, salt and next big-endian sequence number. For AES the
    # first four bytes of the TLS 1.3 static IV occupy the salt field.
    my $info = pack('S2', TLS_1_3_VERSION, $algorithm)
             . ($id == 0x1303 ? $iv . $key : substr($iv, 4) . $key . substr($iv, 0, 4))
             . pack('N2', $reader->{high}, $reader->{seq});
    setsockopt($self->{fh}, SOL_TLS, TLS_RX, $info)
        or die ($self->{ktls} ? "kTLS KeyUpdate failed: $!" : "Cannot install kTLS RX: $!");
}

my sub activate ($self) {
    setsockopt($self->{fh}, SOL_TCP, TCP_ULP, "tls\0") or die "Cannot enable TCP_ULP tls: $!";
    install($self, $self->{client}{reader});
    $self->{ktls} = 1;
}

sub connect ($class, %options) {
    die "kTLS requires LP64 Linux x86-64 or arm64 with syscall" unless supported();
    my $self = $class->SUPER::connect(%options);
    activate($self) unless length $self->{client}{wire};
    return $self;
}

my sub read_record ($self) {
    # The two writable PVs and the iovec must remain alive and unmodified
    # from pack('P', ...) until recvmsg returns. vec creates private storage
    # even if Perl would otherwise share a constant string between calls.
    vec(my $data = '', DATA_SIZE - 1, 8) = 0;
    vec(my $control = '', CONTROL_SIZE - 1, 8) = 0;
    my $iov = pack('PJ', $data, DATA_SIZE);
    # Linux LP64 struct msghdr, including padding after msg_namelen and
    # msg_flags. Kernels can coalesce application records. Control records
    # must arrive intact and with an explicit TLS_GET_RECORD_TYPE cmsg.
    my $msg = pack('x16PJPJx8', $iov, 1, $control, CONTROL_SIZE);
    my $n = syscall($recvmsg, fileno($self->{fh}), $msg, 0);
    return if $n < 0 && ($! == EINTR || $! == EAGAIN || $! == EWOULDBLOCK);
    die "kTLS receive failed: $!" if $n < 0;
    my ($length, $flags) = unpack('x40JL', $msg);
    die "Truncated TLS stream (missing close_notify)\n" unless $n || $length;
    die "Truncated kTLS message" if $flags & (MSG_TRUNC | MSG_CTRUNC)
        || $n > DATA_SIZE || $length > CONTROL_SIZE;
    my ($size, $level, $kind, $type) = unpack('JL2C', $control);
    die "Missing kTLS record type" unless $length >= 17 && $size == 17
        && $level == SOL_TLS && $kind == TLS_GET_RECORD_TYPE;
    die "Invalid inner TLS content type" unless $type == 21 || $type == 22 || $type == 23;
    die "Partial or oversized kTLS control record"
        if $type != 23 && (!($flags & MSG_EOR) || $n > 16384);
    return ($type, substr($data, 0, $n));
}

sub _read_chunk ($self) {
    my $client = $self->{client};
    if (!$self->{ktls}) {
        return $self->SUPER::_read_chunk unless $client->connected;
        # Finish any partial ciphertext left by the final handshake read.
        # Consume exactly that record so the next byte is a record boundary.
        my $len = length $client->{wire};
        if ($len) {
            my $end = $len < 5 ? 5 : 5 + unpack('x3n', $client->{wire});
            return $self->SUPER::_read_chunk($end - $len);
        }
        activate($self);
    }
    my ($type, $body) = read_record($self);
    return 0 unless defined $type;
    die "Too many non-application records" if ++$client->{idle} > 1024;
    my $reader = $client->{reader};
    $client->_content($type, $body);
    if ($reader != $client->{reader}) {
        install($self, $client->{reader});
    } elsif ($type == 22 && ord($body) == 24) {
        # A kernel that recognizes KeyUpdate stops delivering data
        # immediately. Waiting for another fragment would stall the socket.
        die "kTLS cannot continue a fragmented KeyUpdate";
    }
    return 1;
}

1;
