use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS v0.0.1;

use Errno qw(EAGAIN EINTR EWOULDBLOCK);
use Time::HiRes ();
use Perl::Pure::TLS::Client;

our $TRIAL = 1;

sub ca_file ($class, $path = undef) {
    $path //= $ENV{SSL_CERT_FILE};
    if (defined $path) {
        die "Unreadable TLS CA file" unless !ref($path) && -f $path && -r _;
        return $path;
    }
    for my $bundle (qw(
        /etc/ssl/certs/ca-certificates.crt
        /etc/pki/tls/certs/ca-bundle.crt
        /etc/ssl/ca-bundle.pem
        /etc/ssl/cert.pem
        /usr/local/share/certs/ca-root-nss.crt
    )) {
        return $bundle if -f $bundle && -r _;
    }
    die "No TLS CA file found, specify ca_file";
}

sub timeout ($self, $seconds) {
    die "Invalid TLS timeout" unless defined($seconds) && $seconds =~ /\A(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)\z/;
    $self->{timeout} = $seconds;
}

sub version ($self) { return 'TLSv1.3' }
sub pending ($self) { return $self->{failed} ? 0 : $self->{client}->pending }
sub eof ($self)     { return !$self->{failed} && !$self->pending && $self->{client}->eof }

my sub tid () { return threads->can('tid') ? threads->tid : 0 }

# Do not pool a socket with unread data, even a prefix of a TLS record.
sub reusable ($self) {
    return !$self->{failed} && $$ == $self->{pid} && tid() == $self->{tid}
        && $self->{client}->idle;
}

my $monotonic = eval { Time::HiRes::CLOCK_MONOTONIC() };
my sub now () {
    return defined $monotonic ? Time::HiRes::clock_gettime($monotonic) : Time::HiRes::time();
}

my sub wait_for ($self, $read) {
    my $fd = fileno $self->{fh};
    die "Closed TLS socket" unless defined $fd;
    while (1) {
        my $remaining = $self->{deadline} - now();
        die "Timed out during TLS I/O\n" if $remaining < 0 && $self->{timeout};
        vec(my $mask = '', $fd, 1) = 1;
        my $n = $read ? select($mask, undef, undef, $remaining > 0 ? $remaining : 0)
                      : select(undef, $mask, undef, $remaining > 0 ? $remaining : 0);
        return if $n > 0;
        die "Timed out during TLS I/O\n" if !$n;
        die "TLS select: $!" unless $! == EINTR;
    }
}

my sub retry () { return $! == EINTR || $! == EAGAIN || $! == EWOULDBLOCK }

my sub flush ($self) {
    my $wire = $self->{client}->drain;
    my $offset = 0;
    while ($offset < length $wire) {
        wait_for($self, 0);
        my $n = syswrite($self->{fh}, $wire, length($wire) - $offset, $offset);
        next if !defined($n) && retry();
        die "TLS write failed: $!" unless $n;
        $offset += $n;
    }
}

my sub receive ($self) {
    while (1) {
        wait_for($self, 1);
        my $n = sysread($self->{fh}, my $bytes, 32768);
        next if !defined($n) && retry();
        die "TLS read failed: $!" unless defined $n;
        die "Truncated TLS stream (missing close_notify)\n" unless $n;
        $self->{client}->feed($bytes);
        flush($self);
        return;
    }
}

# A single deadline covers partial reads, writes and control messages. Never
# retry an operation on a connection after a partial write or a fatal error.
my sub operation ($self, $code) {
    die "TLS connection failed" if $self->{failed};
    die "Cannot share a TLS connection across processes or threads"
        if $$ != $self->{pid} || tid() != $self->{tid};
    local $SIG{PIPE} = 'IGNORE';
    local $self->{deadline} = now() + $self->{timeout};
    my $blocking = $self->{fh}->blocking(0);
    die "Cannot set nonblocking mode: $!" unless defined $blocking;
    my $result = eval { $code->() };
    my $error = $@;
    if ($blocking && !defined $self->{fh}->blocking(1)) {
        $error ||= "Cannot restore blocking mode: $!";
    }
    if ($error) {
        $self->{failed} = 1;
        delete $self->{client};
        die $error;
    }
    return $result;
}

sub connect ($class, %options) {
    my $fh = delete $options{fh} or die "Expected a connected socket";
    my $hostname = delete $options{hostname};
    my $ca = $class->ca_file(delete $options{ca_file});
    my $self = bless { fh => $fh, pid => $$, tid => tid() }, $class;
    $self->timeout(delete($options{timeout}) // 60);
    die "Unknown TLS option: " . join(', ', sort keys %options) if keys %options;
    operation($self, sub {
        $self->{client} = Perl::Pure::TLS::Client->new($hostname, $ca);
        flush($self);
        until ($self->{client}->connected) {
            receive($self);
            die "TLS server closed during handshake" if $self->{client}->eof;
        }
    });
    return $self;
}

sub read ($self, $max) {
    die "Expected a byte count" unless defined($max) && $max =~ /\A[0-9]+\z/;
    return '' unless $max > 0;
    return operation($self, sub {
        receive($self) until $self->pending || $self->eof;
        return $self->{client}->read($max);
    });
}

sub write ($self, $bytes) {
    die "Expected TLS byte string" unless defined($bytes) && !ref($bytes) && utf8::downgrade($bytes, 1);
    return operation($self, sub {
        for (my $offset = 0; $offset < length($bytes); $offset += 16384) {
            $self->{client}->write(substr($bytes, $offset, 16384));
            flush($self);
        }
        return length $bytes;
    });
}

sub shutdown ($self) {
    operation($self, sub {
        $self->{client}->shutdown;
        flush($self);
    });
    return 1;
}

1;
