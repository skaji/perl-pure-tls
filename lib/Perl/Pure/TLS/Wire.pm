use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Wire;

use Exporter 'import';
our @EXPORT_OK = qw(message client_hello server_key
                    check_extensions certificates signature check_ticket);

# Consume a bounded field, then parse its contents separately so a bad
# inner length can never reach into the next field.
my sub take ($buf, $length) {
    die "Truncated TLS field" if length($$buf) < $length;
    return substr($$buf, 0, $length, '');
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
    return pack('n n/a*', $id, $value);
}

my $http = pack('n C/a*', 9, 'http/1.1');

sub client_hello ($random, $public, $sni) {
    my $ext = '';
    if (defined $sni) {
        my $name = pack('C n/a*', 0, $sni);
        $ext .= extension(0, pack('n/a*', $name));
    }
    $ext .= extension(43, pack('Cn', 2, 0x0304));          # TLS 1.3
    $ext .= extension(10, pack('nn', 2, 29));              # x25519
    $ext .= extension(51, pack('nn n/a*', 36, 29, $public));
    $ext .= extension(13, pack('n*', 6, 0x0804, 0x0401, 0x0501));
    $ext .= extension(16, $http);

    # Empty legacy session ID, TLS_AES_128_GCM_SHA256 and null compression.
    return message(1, pack('n a32 C nn CC n/a*', 0x0303, $random, 0,
        2, 0x1301, 1, 0, $ext));
}

sub server_key ($body) {
    die "Invalid legacy version" unless uint(\$body, 2) == 0x0303;
    my $random = take(\$body, 32);
    die "HelloRetryRequest is unsupported" if unpack('H*', $random) eq
        'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';
    die "Unexpected session ID" if length vector(\$body, 1);
    die "Unsupported TLS cipher suite" unless uint(\$body, 2) == 0x1301;
    die "Unsupported TLS compression" if uint(\$body, 1);
    my %ext = extensions(\$body);
    end_of($body);
    die "Expected TLS 1.3" unless (delete($ext{43}) // '') eq "\x03\x04";
    my $share = delete($ext{51}) // '';
    die "Unexpected ServerHello extension" if keys %ext;
    die "Expected X25519 key share" unless length($share) == 36 && take(\$share, 4) eq "\0\x1d\0\x20";
    return $share;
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
    die "Expected RSA-PSS with SHA-256" unless uint(\$body, 2) == 0x0804;
    my $sig = vector(\$body, 2);
    end_of($body);
    return $sig;
}

sub check_ticket ($body) {
    # Resumption is disabled. Validate framing and discard the ticket.
    take(\$body, 8);
    vector(\$body, 1);
    die "Empty TLS ticket" unless length vector(\$body, 2);
    my %ext = extensions(\$body);
    die "Invalid ticket early_data" if exists($ext{42}) && length($ext{42}) != 4;
    end_of($body);
}

1;
