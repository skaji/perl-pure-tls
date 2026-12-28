use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Client;

use experimental qw(bitwise);
use Digest::SHA ();
use Errno qw(EINTR);
use Perl::Pure::TLS::KeySchedule qw(expand_label handshake_secret master_secret finished);
use Perl::Pure::TLS::PKIX ();
use Perl::Pure::TLS::Record;
use Perl::Pure::TLS::Wire qw(message client_hello server_key check_extensions certificates signature check_ticket);
use Perl::Pure::TLS::X25519 ();
use Perl::Pure::TLS::X509 ();

my sub random_bytes ($size) {
    open my $fh, '<:raw', '/dev/urandom' or die "Cannot open /dev/urandom: $!";
    my $buf = '';
    while (length($buf) < $size) {
        my $n = sysread($fh, $buf, $size - length($buf), length($buf));
        next if !defined($n) && $! == EINTR;
        die "Cannot read /dev/urandom" unless $n;
    }
    return $buf;
}

sub new ($class, $hostname, $ca_file) {
    my ($kind, $name) = Perl::Pure::TLS::PKIX::identity($hostname);
    my $sni = $kind eq 'dns' ? $name : undef;
    utf8::downgrade($sni) if defined $sni;
    my ($random, $private) = unpack('a32a32', random_bytes(64));
    my $hello = client_hello($random, Perl::Pure::TLS::X25519::public_key($private), $sni);
    return bless {
        hostname   => $hostname,
        ca_file    => $ca_file,
        sent_sni   => defined $sni,
        private    => $private,
        transcript => Digest::SHA->new(256)->add($hello),
        state      => 'ServerHello',
        wire       => '',
        fragment   => '',
        outgoing   => pack('C n n/a*', 22, 0x0301, $hello),
        plaintext  => '',
        idle       => 0,
    }, $class;
}

sub connected ($self) { return $self->{state} eq 'connected' }
sub eof ($self)       { return $self->{state} eq 'closed' }
sub pending ($self)   { return length $self->{plaintext} }
sub drain ($self)     { return substr($self->{outgoing}, 0, length($self->{outgoing}), '') }
sub read ($self, $n)  { return substr($self->{plaintext}, 0, $n, '') }

sub idle ($self) {
    return $self->connected && !$self->{sent_close} && !$self->pending
        && !length($self->{wire}) && !length($self->{fragment}) && !length($self->{outgoing});
}

my sub install_handshake_keys ($self, $body) {
    my $peer = server_key($body);
    my $shared = Perl::Pure::TLS::X25519::shared_secret(delete($self->{private}), $peer);
    my $secret = handshake_secret($shared);
    my $hash = $self->{transcript}->clone->digest;
    $self->{master} = master_secret($secret);
    $self->{client_hs} = expand_label($secret, 'c hs traffic', $hash);
    $self->{server_hs} = expand_label($secret, 's hs traffic', $hash);
    $self->{reader} = Perl::Pure::TLS::Record->new($self->{server_hs});
    $self->{writer} = Perl::Pure::TLS::Record->new($self->{client_hs});
}

my sub finish_handshake ($self, $body, $before) {
    my $expected = finished(delete($self->{server_hs}), $before);
    die "Invalid server Finished" if length($body) != 32 || unpack('%32C*', $body ^. $expected);
    my $hash = delete($self->{transcript})->digest;
    my $response = message(20, finished(delete($self->{client_hs}), $hash));
    $self->{outgoing} .= $self->{writer}->seal(22, $response);

    my $master = delete $self->{master};
    $self->{reader} = Perl::Pure::TLS::Record->new(expand_label($master, 's ap traffic', $hash));
    $self->{writer} = Perl::Pure::TLS::Record->new(expand_label($master, 'c ap traffic', $hash));
    $self->{state} = 'connected';
}

my sub post_handshake ($self, $type, $body) {
    if ($type == 4) {
        check_ticket($body);
    } elsif ($type == 24) {
        die "Malformed KeyUpdate" unless $body eq "\0" || $body eq "\1";
        $self->{reader} = $self->{reader}->update;
        if ($body eq "\1" && !$self->{sent_close}) {
            $self->{outgoing} .= $self->{writer}->seal(22, message(24, "\0"));
            $self->{writer} = $self->{writer}->update;
        }
    } else {
        die "Unexpected post-handshake message $type";
    }
}

my %expected = (ServerHello => 2, EncryptedExtensions => 8, Certificate => 11,
    CertificateVerify => 15, Finished => 20);

my sub handshake ($self, $bytes) {
    $self->{fragment} .= $bytes;
    while (length($self->{fragment}) >= 4) {
        my $type = ord $self->{fragment};
        my $size = unpack('N', $self->{fragment}) & 0xffffff;
        die "Unexpected handshake message $type while waiting for $self->{state}"
            unless $self->connected || $type == $expected{$self->{state}};
        die "Oversized handshake message" if $size > ($type == 11 ? 524288 : 131338);
        last if length($self->{fragment}) < 4 + $size;
        my $raw = substr($self->{fragment}, 0, 4 + $size, '');
        my $body = substr($raw, 4);
        # No record may straddle a change of traffic keys.
        die "Trailing handshake data at key change"
            if length($self->{fragment}) && ($type == 2 || $type == 20 || $type == 24);
        if ($self->connected) {
            post_handshake($self, $type, $body);
            next;
        }

        my $before = $self->{transcript}->clone->digest;
        $self->{transcript}->add($raw);
        if ($type == 2) {
            install_handshake_keys($self, $body);
            $self->{state} = 'EncryptedExtensions';
        } elsif ($type == 8) {
            check_extensions($body, $self->{sent_sni});
            $self->{state} = 'Certificate';
        } elsif ($type == 11) {
            $self->{leaf} = Perl::Pure::TLS::X509::verify_chain(
                certificates($body), $self->{hostname}, $self->{ca_file}, time
            ) or die "Untrusted certificate";
            $self->{state} = 'CertificateVerify';
        } elsif ($type == 15) {
            my $signed = (' ' x 64) . "TLS 1.3, server CertificateVerify\0" . $before;
            Perl::Pure::TLS::X509::verify_signature(delete($self->{leaf}), $signed, signature($body))
                or die "Invalid CertificateVerify";
            $self->{state} = 'Finished';
        } elsif ($type == 20) {
            finish_handshake($self, $body, $before);
        }
    }
}

my sub record ($self, $type, $header, $bytes) {
    if ($type == 20 && !$self->connected && $bytes eq "\1") {
        return; # Compatibility ChangeCipherSpec, outside the transcript.
    }
    if ($self->{reader}) {
        die "Expected encrypted TLS record" unless $type == 23;
        ($type, $bytes) = $self->{reader}->open($header, $bytes);
    } elsif ($type != 22 && $type != 21) {
        die "Unexpected plaintext TLS record $type";
    }

    die "Interleaved handshake fragments" if length($self->{fragment}) && $type != 22;
    if ($type == 22) {
        die "Empty handshake record" unless length $bytes;
        handshake($self, $bytes);
    } elsif ($type == 21) {
        die "Malformed TLS alert" unless length($bytes) == 2;
        my $alert = ord substr($bytes, 1);
        die "TLS alert $alert" unless $alert == 0 && $self->connected;
        $self->{state} = 'closed';
    } elsif ($type == 23 && $self->connected) {
        $self->{plaintext} .= $bytes;
        $self->{idle} = 0 if length $bytes;
    } else {
        die "Premature TLS application data";
    }
}

# Feed arbitrary chunks. A fatal parse or authentication failure invalidates
# the connection, including all queued output.
sub feed ($self, $chunk) {
    die "TLS connection failed" if $self->{state} eq 'failed';
    return if $self->eof;
    $self->{wire} .= $chunk;
    eval {
        while (length($self->{wire}) >= 5) {
            my ($type, $size) = unpack('Cx2n', $self->{wire});
            die "Oversized TLS record" if $size > ($type == 23 ? 16401 : 16384);
            last if length($self->{wire}) < 5 + $size;
            my $header = substr($self->{wire}, 0, 5, '');
            my $bytes = substr($self->{wire}, 0, $size, '');
            die "Too many non-application records" if ++$self->{idle} > 1024;
            record($self, $type, $header, $bytes);
            if ($self->eof) {
                $self->{wire} = '';
                last;
            }
        }
        1;
    } or do {
        my $error = $@;
        %$self = (state => 'failed', plaintext => '', outgoing => '');
        die $error;
    };
}

sub write ($self, $bytes) {
    die "TLS connection not writable" unless $self->connected && !$self->{sent_close};
    $self->{outgoing} .= $self->{writer}->seal(23, $bytes);
}

sub shutdown ($self) {
    return if $self->{sent_close};
    die "TLS handshake incomplete" unless $self->connected || $self->eof;
    $self->{outgoing} .= $self->{writer}->seal(21, "\1\0");
    $self->{sent_close} = 1;
}

1;
