use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::Client;

use Perl::Standalone::TLS::Native;

my %suites = (
    0x1301 => 'TLS_AES_128_GCM_SHA256',
    0x1302 => 'TLS_AES_256_GCM_SHA384',
    0x1303 => 'TLS_CHACHA20_POLY1305_SHA256',
);

# The loopback tests can restrict the offer without adding a public TLS option.
sub _only_suite () { return 0 }

# Normalize the reference identity before handing it to rustls. Do not
# reinterpret ambiguous numeric addresses as DNS names.
my sub hostname ($host) {
    die "Invalid TLS hostname\n"
        if !defined($host) || ref($host) || !length($host) || length($host) > 254
        || $host =~ /[^\x21-\x7e]/;
    utf8::downgrade($host);
    if ($host =~ /:/) {
        $host =~ s/\A\[(.+)\]\z/$1/;
        return $host;
    }
    $host =~ s/\.\z//;
    if ($host =~ /\A(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*\z/i) {
        my @parts = split /\./, $host;
        die "Invalid IPv4 address\n"
            unless @parts == 4 && !grep { !/\A(?:0|[1-9][0-9]{0,2})\z/ || $_ > 255 } @parts;
    }
    die "Invalid DNS name\n" if !length($host) || length($host) > 253;
    for (split /\./, $host, -1) {
        die "Invalid DNS label\n" unless /\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/;
    }
    return lc $host;
}

sub new ($class, $host, $file) {
    my $name = hostname($host);
    my $native = Perl::Standalone::TLS::Native->instance;
    open my $fh, '<:raw', $file or die "Cannot open CA bundle: $!";
    local $/;
    my $pem = <$fh>;
    close $fh or die "Cannot close CA bundle: $!";
    die "Empty TLS CA bundle\n" unless defined($pem) && length $pem;
    my $id = $native->call('N' . pack('n', _only_suite()) . $name, $pem);
    die "Invalid TLS handle" unless length($id) == 16;
    return bless {
        native => $native, id => $id, plaintext => '',
        header => '', remaining => 0,
    }, $class;
}

# A cloned interpreter must never release the original interpreter's handle.
sub CLONE_SKIP ($class) { 1 }

sub DESTROY ($self) {
    return if !defined($self->{id}) || ${^GLOBAL_PHASE} eq 'DESTRUCT';
    local ($@, $!, $?);
    eval { $self->{native}->call('X' . $self->{id}) };
}

sub connected ($self) { return $self->{connected} }
sub eof ($self)       { return $self->{eof} }
sub pending ($self)   { return length $self->{plaintext} }
sub read ($self, $n)  { return substr($self->{plaintext}, 0, $n, '') }

sub idle ($self) {
    return $self->connected && !$self->eof && !$self->{sent_close} && !$self->pending
        && !length($self->{header}) && !$self->{remaining};
}

# rustls buffers partial records internally. Track only the outer framing
# for HTTP connection pooling, never to decide which bytes to authenticate.
my sub track_boundary ($self, $wire) {
    my $pos = $self->{remaining};
    my $len = length $wire;
    while ($pos < $len) {
        if (length($self->{header}) || $len - $pos < 5) {
            my $part = substr($wire, $pos, 5 - length($self->{header}));
            $self->{header} .= $part;
            $pos += length $part;
            last if length($self->{header}) < 5;
            $pos += unpack('x3n', $self->{header});
            $self->{header} = '';
        } else {
            $pos += 5 + unpack('n', substr($wire, $pos + 3, 2));
        }
    }
    $self->{remaining} = $pos - $len;
}

sub feed ($self, $wire) {
    my ($pos, $more) = (0, 0);
    do {
        my $reply = $self->{native}->call('F' . $self->{id} . pack('N', $pos), $wire);
        die "Incomplete native TLS response" if length($reply) < 7;
        my $next;
        ($next, $self->{connected}, $self->{eof}, $more) = unpack 'NCCC', $reply;
        die "Invalid TLS input offset" if $next > length($wire) || $next < $pos
            || ($next == $pos && length($reply) == 7 && !$self->{eof});
        $pos = $next;
        $self->{plaintext} .= substr($reply, 7);
    } while ($more || (!$self->eof && $pos < length $wire));
    track_boundary($self, $wire);
    if ($self->connected && !defined $self->{cipher_suite}) {
        my ($suite, $group) = unpack 'nn', $self->{native}->call('S' . $self->{id});
        $self->{cipher_suite} = $suites{$suite} // die "Unexpected TLS cipher suite";
        $self->{group} = $group;
    }
}

sub drain ($self) {
    my $wire = '';
    while (length(my $part = $self->{native}->call('D' . $self->{id}))) {
        $wire .= $part;
    }
    return $wire;
}

sub write ($self, $bytes) {
    die "TLS connection closed" if $self->{sent_close} || $self->eof;
    $self->{native}->call('W' . $self->{id}, $bytes);
}

sub shutdown ($self) {
    return if $self->{sent_close};
    $self->{native}->call('C' . $self->{id});
    $self->{sent_close} = 1;
}

1;
