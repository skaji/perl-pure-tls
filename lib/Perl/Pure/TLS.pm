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
    if (!defined($path) && $^O eq 'MSWin32') {
        require Mozilla::CA;
        $path = Mozilla::CA::SSL_ca_file() // die "No Mozilla CA bundle found";
    }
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
sub cipher_suite ($self) { return $self->{cipher_suite} }
sub pending ($self) { return $self->{failed} ? 0 : $self->{client}->pending }
sub eof ($self)     { return !$self->{failed} && !$self->pending && $self->{client}->eof }

my sub tid () { return threads->can('tid') ? threads->tid : 0 }

# Do not pool a socket with unread data, even a prefix of a TLS record.
sub reusable ($self) {
    return !$self->{failed} && $$ == $self->{pid} && tid() == $self->{tid}
        && $self->{client}->idle;
}

# Strawberry Perl 5.24 exposes CLOCK_MONOTONIC but not clock_gettime.
my $monotonic = eval {
    my $id = Time::HiRes::CLOCK_MONOTONIC();
    defined(Time::HiRes::clock_gettime($id)) ? $id : undef;
};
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

# Read one chunk in nonblocking mode. A false return asks receive()
# to retry under the same deadline.
sub _read_chunk ($self, $limit = undef) {
    # Leave room for several complete records on a busy socket. The
    # nonblocking read still returns immediately for a short response.
    $limit //= $self->{client}->connected ? 131072 : 32768;
    my $n = sysread($self->{fh}, my $bytes, $limit);
    return 0 if !defined($n) && retry();
    die "TLS read failed: $!" unless defined $n;
    die "Truncated TLS stream (missing close_notify)\n" unless $n;
    $self->{client}->feed($bytes);
    return 1;
}

my sub receive ($self) {
    while (1) {
        wait_for($self, 1);
        next unless $self->_read_chunk;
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
        $self->{cipher_suite} = $self->{client}{suite}{name};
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

=head1 NAME

Perl::Pure::TLS - Experimental TLS 1.3 client for Unix and Windows

=head1 SYNOPSIS

    use IO::Socket::INET;
    use Perl::Pure::TLS;

    my $host = 'github.com';
    my $tcp = IO::Socket::INET->new(
        PeerHost => $host, PeerPort => 443, Proto => 'tcp', Timeout => 30,
    ) or die $!;
    my $tls = Perl::Pure::TLS->connect(
        fh => $tcp, hostname => $host, timeout => 30,
    );
    $tls->write("GET / HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n");
    while (length(my $bytes = $tls->read(16384))) {
        print $bytes;
    }
    close $tcp;

=head1 DESCRIPTION

This experimental client requires Perl 5.24 or later and a trusted PEM root
bundle. Unix uses C</dev/urandom> and core modules. On Windows, use Strawberry
Perl with L<Win32::API> for C<BCryptGenRandom> and L<Mozilla::CA> for the
default bundle.

It offers TLS 1.3 and HTTP/1.1 via ALPN. Key exchange uses X25519 or P-256
after a HelloRetryRequest. Cipher suites in preference order are
C<TLS_AES_128_GCM_SHA256>, C<TLS_CHACHA20_POLY1305_SHA256> and
C<TLS_AES_256_GCM_SHA384>. Server authentication uses ECDSA with P-256 or
P-384, or RSA-PSS with an RSA key of 2048 to 4096 bits. Certificate chains
may mix these key types and may also use RSA PKCS#1 v1.5 signatures.

=head1 NATIVE ACCELERATION

Install L<Perl::Pure::Native> v0.0.1 or later to use the bundled native
AES-GCM, ChaCha20-Poly1305 and X25519 implementation. It supports
compatible 64-bit Perls on Linux and macOS (amd64 and arm64) and
64-bit Strawberry Perl on Windows (amd64).
The first connection tries this backend automatically. If the module
is absent, loading fails or a startup self-test fails, the client uses
Perl. It remembers the choice for this interpreter. Loading this module
alone does not load any native image.

To override the default, call one of these methods before connecting.

    use Perl::Pure::TLS::Native;
    Perl::Pure::TLS::Native->disable;  # Use Perl and skip native setup
    # Perl::Pure::TLS::Native->enable;  # Require native support or die

C<< Perl::Pure::TLS::Native->try_enable >> attempts initialization
explicitly and returns a boolean. Both C<enable> and C<try_enable> can
retry after a failure or C<disable>. Changes apply to new connections.
Existing connections keep their backend, including during a handshake.
An authentication error is always fatal.

Linux tries an anonymous memory file first. macOS and the Linux fallback
load a temporary file under F</tmp>. Windows keeps the bridge and TLS
DLLs in temporary directories until interpreter shutdown.
Call C<disable> before the first
connection to avoid loading the bundled code. Disabling later leaves
already loaded code mapped.

=head1 METHODS

=head2 connect

    my $tls = Perl::Pure::TLS->connect(
        fh => $socket, hostname => $host,
        ca_file => $path, timeout => 60,
    );

Pass a connected, unbuffered TCP socket and the intended server identity.
Use the original DNS name in ASCII form or an IP literal. The client sends
SNI for DNS names and verifies the corresponding subject alternative name.
The caller owns the socket and must close it on success or failure. Do not
read or write raw bytes on the socket while TLS is active. Do not share or
copy a live TLS connection across processes or threads.

C<ca_file> is optional. The client checks an explicit path first, then
C<SSL_CERT_FILE>, then L<Mozilla::CA> on Windows or common system bundle
locations on Unix. It does not use the Windows certificate store. An unreadable
configured file is an error. C<Perl::Pure::TLS-E<gt>ca_file($path)> returns
the selected path. Verification cannot be disabled. Keep the CA bundle and
this module current. The module rejects eight compromised eMudhra intermediate
public keys even with older bundles. It does not fetch revocation updates
or inherit browser or platform distrust policies.

C<timeout> sets an I/O deadline in seconds for each operation, default 60.
C<< $tls->timeout($seconds) >> changes it. The client temporarily uses
nonblocking I/O and restores the previous socket mode. The deadline does
not interrupt computation or name resolution.

=head2 read

C<< $tls->read($max) >> returns up to C<$max> authenticated bytes.
For a positive byte count, an empty string indicates a peer close_notify.
A bare TCP EOF raises an exception. C<pending> counts buffered application
bytes. C<eof> reports a clean close after those bytes have been consumed.

=head2 write

C<< $tls->write($bytes) >> sends all bytes and returns the byte count.
The caller must encode character data first.

=head2 shutdown

Send close_notify without closing the socket. Reads may continue.
The client handles peer KeyUpdate messages, rotates its own sending keys
before the record limit and discards session tickets.

=head2 version

Returns C<TLSv1.3> after a successful handshake.

=head2 cipher_suite

Returns the negotiated TLS 1.3 cipher suite name, such as
C<TLS_AES_256_GCM_SHA384>.

=head2 reusable

Reports whether the TLS state is idle with no buffered data. The caller
must also check socket readiness and the connection's origin before reuse.

=head1 LIMITATIONS

Methods throw on errors. Discard the connection after a protocol, transport
or authentication error. The client does not send fatal alerts on every
error. It supports a subset of X.509 and does not check CRLs or OCSP.
It sends an empty certificate list when asked for client authentication.
Servers requiring a client certificate cannot be used. TLS 1.2, session
resumption and 0-RTT are unsupported. No constant-time guarantee or
independent security audit is available. Do not use this module to protect
sensitive data.

=cut
