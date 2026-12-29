use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Client;

use experimental qw(bitwise);
use Digest::SHA ();
use Perl::Pure::TLS::EC ();
use Perl::Pure::TLS::KeySchedule qw(expand_label handshake_secret master_secret finished);
use Perl::Pure::TLS::Native ();
use Perl::Pure::TLS::PKIX ();
use Perl::Pure::TLS::Random ();
use Perl::Pure::TLS::Record;
use Perl::Pure::TLS::Wire qw(message client_hello server_hello check_extensions
                            certificate_request certificates signature);
use Perl::Pure::TLS::X25519 ();
use Perl::Pure::TLS::X509 ();

sub new ($class, $hostname, $ca_file) {
    my ($kind, $name) = Perl::Pure::TLS::PKIX::identity($hostname);
    my $sni = $kind eq 'dns' ? $name : undef;
    utf8::downgrade($sni) if defined $sni;
    # Keep the same backend through retries, even if the application changes
    # the default while this connection is waiting for ServerHello.
    my $crypto = Perl::Pure::TLS::Native::for_connection();
    my ($random, $private) = unpack('a32a32', Perl::Pure::TLS::Random::bytes(64));
    my $public = Perl::Pure::TLS::X25519::public_key($private, $crypto);
    my $hello = client_hello($random, $public, $sni);
    return bless {
        hostname   => $hostname,
        ca_file    => $ca_file,
        crypto     => $crypto,
        sent_sni   => defined $sni,
        private    => $private,
        group      => 29,
        first      => { random => $random, public => $public, sni => $sni, hello => $hello },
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

my sub retry_hello ($self, $first, $reply, $raw) {
    my $transcript = $self->{transcript};
    # RFC 9846 section 4.1. Replace ClientHello1 with message_hash.
    my $hash = $transcript->digest;
    $transcript->add(message(254, $hash), $raw);
    my $public = $first->{public};
    if ($reply->{group} == 23) {
        ($self->{private}, $public) = Perl::Pure::TLS::EC::generate();
        $self->{group} = 23;
    }
    my $hello = client_hello($first->{random}, $public, $first->{sni}, $self->{group}, $reply->{cookie});
    $transcript->add($hello);
    # A long cookie can push ClientHello2 past the plaintext record limit.
    while (length $hello) {
        $self->{outgoing} .= pack('C n n/a*', 22, 0x0303, substr($hello, 0, 16384, ''));
    }
}

my sub receive_hello ($self, $body, $raw) {
    my $reply = server_hello($body, $self->{group}, $self->{suite}, $self->{crypto});
    my $suite = $self->{suite} = $reply->{suite};
    # Only now do we know which hash to use for the transcript.
    if (my $first = delete $self->{first}) {
        $self->{transcript} = Digest::SHA->new($suite->{bits})->add($first->{hello});
        return retry_hello($self, $first, $reply, $raw) if $reply->{retry};
    }
    $self->{transcript}->add($raw);
    my $private = delete $self->{private};
    my $shared = $self->{group} == 23
        ? Perl::Pure::TLS::EC::shared_secret($private, $reply->{peer})
        : Perl::Pure::TLS::X25519::shared_secret($private, $reply->{peer}, $self->{crypto});
    my $secret = handshake_secret($shared, $suite->{bits});
    my $hash = $self->{transcript}->clone->digest;
    $self->{master} = master_secret($secret);
    $self->{client_hs} = expand_label($secret, 'c hs traffic', $hash);
    $self->{server_hs} = expand_label($secret, 's hs traffic', $hash);
    $self->{reader} = Perl::Pure::TLS::Record->new($self->{server_hs}, $suite);
    $self->{writer} = Perl::Pure::TLS::Record->new($self->{client_hs}, $suite);
    $self->{state} = 'EncryptedExtensions';
}

my sub finish_handshake ($self, $body, $before) {
    my $expected = finished(delete($self->{server_hs}), $before);
    die "Invalid server Finished" if length($body) != length($expected) || unpack('%32C*', $body ^. $expected);
    my $transcript = delete $self->{transcript};
    my $hash = $transcript->clone->digest;
    # Application secrets end at the server Finished. Only the client's
    # Finished also covers our empty Certificate (RFC 9846 section 4.5.1).
    my $response = '';
    if (delete $self->{requested}) {
        $response = message(11, "\0" x 4);
        $transcript->add($response);
    }
    $response .= message(20, finished(delete($self->{client_hs}), $transcript->digest));
    $self->{outgoing} .= $self->{writer}->seal(22, $response);

    my $master = delete $self->{master};
    $self->{reader} = Perl::Pure::TLS::Record->new(expand_label($master, 's ap traffic', $hash), $self->{suite});
    $self->{writer} = Perl::Pure::TLS::Record->new(expand_label($master, 'c ap traffic', $hash), $self->{suite});
    $self->{state} = 'connected';
}

my sub send_key_update ($self) {
    # RFC 9846 section 4.7.3. At the send limit a peer's request for
    # a reciprocal update is ignored. A mandatory local rotation fails.
    return 0 if ($self->{updates} // 0) >= 2**48 - 1;
    $self->{outgoing} .= $self->{writer}->seal(22, message(24, "\0"));
    $self->{writer} = $self->{writer}->update;
    ++$self->{updates};
    return 1;
}

my sub key_update ($self, $body) {
    die "Malformed KeyUpdate" unless $body eq "\0" || $body eq "\1";
    $self->{reader} = $self->{reader}->update;
    send_key_update($self) if $body eq "\1" && !$self->{sent_close};
}

my %expected = (ServerHello => 2, EncryptedExtensions => 8, Certificate => 11,
    CertificateVerify => 15, Finished => 20);

my sub handshake ($self, $bytes) {
    $self->{fragment} .= $bytes;
    while (length($self->{fragment}) >= 4) {
        my $type = ord $self->{fragment};
        my $size = unpack('N', $self->{fragment}) & 0xffffff;
        if ($self->connected) {
            die "Unexpected post-handshake message $type" unless $type == 4 || $type == 24;
            die "Malformed KeyUpdate" if $type == 24 && $size != 1;
        } else {
            my $request = $type == 13 && $self->{state} eq 'Certificate' && !$self->{requested};
            die "Unexpected handshake message $type while waiting for $self->{state}"
                unless $request || $type == $expected{$self->{state}};
        }
        die "Oversized handshake message" if $size > ($type == 11 ? 524288 : 131338);
        last if length($self->{fragment}) < 4 + $size;
        my $raw = substr($self->{fragment}, 0, 4 + $size, '');
        my $body = substr($raw, 4);
        # No record may straddle a change of traffic keys.
        die "Trailing handshake data at key change"
            if length($self->{fragment}) && ($type == 2 || $type == 20 || $type == 24);
        if ($self->connected) {
            # No resumption. Ignore NewSessionTicket (RFC 9846 section 4.7.1).
            key_update($self, $body) if $type == 24;
            next;
        }

        if ($type == 2) {
            receive_hello($self, $body, $raw);
            next;
        }
        my $before = $self->{transcript}->clone->digest;
        $self->{transcript}->add($raw);
        if ($type == 8) {
            check_extensions($body, $self->{sent_sni});
            $self->{state} = 'Certificate';
        } elsif ($type == 13) {
            certificate_request($body);
            $self->{requested} = 1;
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

    $self->_content($type, $bytes);
}

# The record layer has already checked protection, padding and type.
sub _content ($self, $type, $bytes) {
    die "Interleaved handshake fragments" if length($self->{fragment}) && $type != 22;
    if ($type == 22) {
        die "Empty handshake record" unless length $bytes;
        handshake($self, $bytes);
    } elsif ($type == 21) {
        die "Malformed TLS alert" unless length($bytes) == 2;
        my $alert = ord substr($bytes, 1);
        return if $alert == 90; # user_canceled precedes close_notify.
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
            # Never wait for more input to fill a batch or skip a
            # handshake fragment, idle limit or handshake state check.
            if ($type == 23 && length($self->{wire}) >= 2 * (5 + $size)
                && $self->connected && !length($self->{fragment}) && $self->{idle} < 1024) {
                my ($used, $body) = $self->{reader}->_open_batch($self->{wire}, $size);
                if ($used) {
                    substr($self->{wire}, 0, $used, '');
                    $self->_content(23, $body);
                    next;
                }
            }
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
        $self->%* = (state => 'failed', plaintext => '', outgoing => '');
        die $error;
    };
}

sub write ($self, $bytes) {
    die "TLS connection not writable" unless $self->connected && !$self->{sent_close};
    die "TLS key update limit reached" if $self->{writer}->needs_update && !send_key_update($self);
    $self->{outgoing} .= $self->{writer}->seal(23, $bytes);
}

sub shutdown ($self) {
    return if $self->{sent_close};
    die "TLS handshake incomplete" unless $self->connected || $self->eof;
    $self->{outgoing} .= $self->{writer}->seal(21, "\1\0");
    $self->{sent_close} = 1;
}

1;
