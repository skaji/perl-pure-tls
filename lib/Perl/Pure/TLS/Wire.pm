use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Wire;

use Exporter 'import';
use Perl::Pure::TLS::CipherSuite qw(cipher_suite offered_suites);
use Perl::Pure::TLS::Native ();
our @EXPORT_OK = qw(message client_hello server_hello
                    check_extensions certificate_request certificates signature);

# Consume a bounded field, then parse its contents separately so a bad
# inner length can never reach into the next field.
my sub take ($buf, $length) {
    die "Truncated TLS field" if length($buf->$*) < $length;
    return substr($buf->$*, 0, $length, '');
}

my sub uint ($buf, $width) {
    return unpack('N', ("\0" x (4 - $width)) . take($buf, $width));
}

my sub vector ($buf, $width) {
    return take($buf, uint($buf, $width));
}

my sub end_of ($buf) {
    die "Unexpected trailing TLS data" if length $buf;
}

my sub extensions ($buf) {
    my $block = vector($buf, 2);
    my %ext;
    while (length $block) {
        my $type = uint(\$block, 2);
        die "Duplicate TLS extension $type" if exists $ext{$type};
        $ext{$type} = vector(\$block, 2);
    }
    return %ext;
}

sub message ($type, $body) {
    die "TLS handshake message too long" if length($body) > 0xffffff;
    return pack('N', ($type << 24) | length($body)) . $body;
}

my sub extension ($id, $value) {
    die "Oversized TLS extension" if length($value) > 65535;
    return pack('n n/a*', $id, $value);
}

my sub list16 (@ids) { return pack('n/a*', pack('n*', @ids)) }

my $http = pack('n C/a*', 9, 'http/1.1');
my $retry_random = pack 'H*', 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';
my @signatures = (0x0403, 0x0503, 0x0804, 0x0805, 0x0806);
my @cert_signatures = (@signatures, 0x0401, 0x0501, 0x0601);

sub client_hello ($random, $public, $sni, $group = 29, $cookie = undef) {
    my $ext = '';
    if (defined $sni) {
        my $name = pack('C n/a*', 0, $sni);
        $ext .= extension(0, pack('n/a*', $name));
    }
    $ext .= extension(43, pack('Cn', 2, 0x0304));          # TLS 1.3
    $ext .= extension(10, list16(29, 23));                 # X25519, P-256
    $ext .= extension(51, pack('n/a*', pack('n n/a*', $group, $public)));
    $ext .= extension(13, list16(@signatures));
    $ext .= extension(50, list16(@cert_signatures));       # PKCS#1 only in certificates
    $ext .= extension(16, $http);
    $ext .= extension(44, pack('n/a*', $cookie)) if defined $cookie;
    die "Oversized ClientHello extensions" if length($ext) > 65535;

    # Empty legacy session ID and null compression.
    return message(1, pack('n a32 C', 0x0303, $random, 0)
        . list16(offered_suites()) . pack('CC n/a*', 1, 0, $ext));
}

sub server_hello ($body, $group = 29, $retry_suite = undef, $crypto = Perl::Pure::TLS::Native::backend()) {
    die "Invalid legacy version" unless uint(\$body, 2) == 0x0303;
    my $retry = take(\$body, 32) eq $retry_random;
    die "Second HelloRetryRequest" if $retry && $retry_suite;
    die "Unexpected session ID" if length vector(\$body, 1);
    my $suite = cipher_suite(uint(\$body, 2), $crypto);
    die "Changed cipher suite after HelloRetryRequest" if $retry_suite && $retry_suite->{id} != $suite->{id};
    die "Unsupported TLS compression" if uint(\$body, 1);
    my %ext = extensions(\$body);
    end_of($body);
    die "Expected TLS 1.3" unless (delete($ext{43}) // '') eq "\x03\x04";
    my $share = delete $ext{51};
    if ($retry) {
        # A cookie-only retry must keep the X25519 share. Otherwise the
        # server must request the one other group we advertised.
        my $cookie = delete $ext{44};
        die "Unexpected HelloRetryRequest extension" if keys %ext;
        die "Empty HelloRetryRequest" unless defined($share) || defined($cookie);
        if (defined $share) {
            die "Invalid HelloRetryRequest group" unless $share eq pack('n', 23);
            $group = 23;
        }
        if (defined $cookie) {
            my $value = vector(\$cookie, 2);
            end_of($cookie);
            die "Empty HelloRetryRequest cookie" unless length $value;
            $cookie = $value;
        }
        return { retry => 1, suite => $suite, group => $group, cookie => $cookie };
    }
    die "Unexpected ServerHello extension" if keys %ext;
    die "Unexpected ServerHello group" unless defined($share) && uint(\$share, 2) == $group;
    my $peer = vector(\$share, 2);
    end_of($share);
    die "Invalid server key share" unless length($peer) == ($group == 29 ? 32 : 65);
    return { suite => $suite, group => $group, peer => $peer };
}

sub check_extensions ($body, $sent_sni) {
    my %ext = extensions(\$body);
    end_of($body);
    if (exists $ext{0}) {
        die "Invalid server_name acknowledgement" unless $sent_sni && delete($ext{0}) eq '';
    }
    if (exists $ext{16}) {
        die "Unexpected ALPN protocol" unless delete($ext{16}) eq $http;
    }
    if (exists $ext{10}) {
        my $groups = delete $ext{10};
        my $list = vector(\$groups, 2);
        end_of($groups);
        die "Invalid supported groups" if !length($list) || length($list) % 2;
    }
    die "Unexpected EncryptedExtensions extension" if keys %ext;
}

# We have no client credentials. Validate the main-handshake request and
# its signature lists even though we will send an empty Certificate.
sub certificate_request ($body) {
    die "Nonempty CertificateRequest context" if length vector(\$body, 1);
    my %ext = extensions(\$body);
    end_of($body);
    die "Missing CertificateRequest signature algorithms" unless exists $ext{13};
    for my $id (13, 50) {
        next unless exists $ext{$id};
        my $list = vector(\$ext{$id}, 2);
        end_of($ext{$id});
        die "Invalid CertificateRequest signature algorithms" if !length($list) || length($list) % 2;
    }
    # Ignore unrecognized request extensions. These known extensions
    # are only legal in other handshake messages (RFC 9846 section 4.3).
    for my $id (10, 16, 41, 42, 43, 44, 45, 49, 51) {
        die "Unexpected CertificateRequest extension" if exists $ext{$id};
    }
}

sub certificates ($body) {
    die "Unexpected certificate request context" if length vector(\$body, 1);
    my $list = vector(\$body, 3);
    end_of($body);
    my @chain;
    while (length $list) {
        die "Too many TLS certificates" if @chain >= 10;
        my $der = vector(\$list, 3);
        die "Invalid TLS certificate length" if !length($der) || length($der) > 65536;
        die "Unexpected TLS certificate extension" if length vector(\$list, 2);
        push @chain, $der;
    }
    die "Missing server certificate" unless @chain;
    return \@chain;
}

sub signature ($body) {
    my $scheme = uint(\$body, 2);
    die "Unsupported CertificateVerify scheme" unless grep { $_ == $scheme } @signatures;
    my $sig = vector(\$body, 2);
    end_of($body);
    die "Empty CertificateVerify signature" unless length $sig;
    return ($sig, $scheme);
}

1;
