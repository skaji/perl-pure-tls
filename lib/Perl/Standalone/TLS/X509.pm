use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::X509;

use MIME::Base64 qw(decode_base64 encode_base64);
use Time::Local qw(timegm);
use Perl::Standalone::TLS::DER;
use Perl::Standalone::TLS::Distrust ();
use Perl::Standalone::TLS::PKIX;
use Perl::Standalone::TLS::RSA;

# RFC 5480 named curves. Keep the curve distinct from the hash used by
# the issuer. For example, an RSA CA can issue a P-256 server certificate.
my %curves = (
    '2a8648ce3d030107' => ['p256', 65],
    '2b81040022'       => ['p384', 97],
);

my sub subject_key ($der) {
    Perl::Standalone::TLS::Distrust::check_spki($der);
    my $spki = Perl::Standalone::TLS::DER->new($der)->sequence;
    my $algorithm = $spki->sequence;
    my $oid = $algorithm->oid;
    my $bytes = $spki->octets;
    $spki->end;
    if ($oid eq '2a864886f70d010101') {  # rsaEncryption
        die "Invalid rsaEncryption parameters\n" unless $algorithm->take(5) eq '';
        $algorithm->end;
        return (key_type => 'rsa', key => Perl::Standalone::TLS::RSA::public_key($bytes));
    }
    die "Unsupported certificate public key algorithm\n" unless $oid eq '2a8648ce3d0201';
    my $curve = $curves{$algorithm->oid} // die "Unsupported EC named curve\n";
    $algorithm->end;
    die "Expected an uncompressed EC public key\n"
        unless length($bytes) == $curve->[1] && ord($bytes) == 4;
    return (key_type => $curve->[0], point => $bytes);
}

# Validate points before use, avoiding EC arithmetic for unrelated roots.
my sub ec_key ($cert) {
    require Perl::Standalone::TLS::EC;
    return $cert->{key} //= Perl::Standalone::TLS::EC::public_key($cert->{key_type}, $cert->{point});
}

# RFC 4055 permits absent or NULL parameters for SHA-2 identifiers.
my sub null_or_absent ($reader) {
    die "Invalid signature algorithm parameters\n" if $reader->more && $reader->take(5) ne '';
    $reader->end;
}

my %pss_hash = (
    '608648016503040201' => ['sha256', 32],
    '608648016503040202' => ['sha384', 48],
    '608648016503040203' => ['sha512', 64],
);

my sub digest_identifier ($reader) {
    my $algorithm = $reader->sequence;
    $reader->end;
    my $profile = $pss_hash{$algorithm->oid} // die "Unsupported RSA-PSS digest\n";
    null_or_absent($algorithm);
    return $profile;
}

my sub pss_parameters ($params) {
    # The defaults (SHA-1, MGF1-SHA1 and a 20-byte salt) are outside
    # our profile. The default trailerField of 1 must be absent in DER.
    my ($hash, $size) = digest_identifier($params->sequence(0xa0))->@*;
    my $explicit = $params->sequence(0xa1);
    my $mgf = $explicit->sequence;
    $explicit->end;
    die "Invalid RSA-PSS mask generation algorithm\n"
        unless $mgf->oid eq '2a864886f70d010108' && digest_identifier($mgf)->[0] eq $hash;
    my $salt = $params->sequence(0xa2);
    die "Invalid RSA-PSS salt length\n" unless $salt->number == $size;
    $salt->end;
    $params->end;
    return $hash;
}

my %certificate_signatures = (
    '2a864886f70d01010b' => ['pkcs1', 'sha256'],
    '2a864886f70d01010c' => ['pkcs1', 'sha384'],
    '2a864886f70d01010d' => ['pkcs1', 'sha512'],
    '2a8648ce3d040302'   => ['ecdsa', 'sha256'],
    '2a8648ce3d040303'   => ['ecdsa', 'sha384'],
);

my sub certificate_algorithm ($bytes) {
    my $algorithm = Perl::Standalone::TLS::DER->new($bytes);
    my $oid = $algorithm->oid;
    if ($oid eq '2a864886f70d01010a') {  # RSASSA-PSS
        my $hash = pss_parameters($algorithm->sequence);
        $algorithm->end;
        return ('pss', $hash);
    }
    my $profile = $certificate_signatures{$oid} // die "Unsupported certificate signature algorithm\n";
    # ECDSA-with-SHA2 identifiers have no parameters (RFC 5758).
    if ($profile->[0] eq 'pkcs1') {
        null_or_absent($algorithm);
    } else {
        $algorithm->end;
    }
    return $profile->@*;
}

my sub date ($validity) {
    my $tag = $validity->peek;
    die "Invalid certificate time\n" unless $tag == 0x17 || $tag == 0x18;
    my $text = $validity->take($tag);
    if ($tag == 0x17) {
        die "Invalid UTCTime\n" unless $text =~ /\A[0-9]{12}Z\z/;
        $text = (substr($text, 0, 2) < 50 ? '20' : '19') . $text;
    }
    die "Invalid certificate date\n"
        unless $text =~ /\A([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z\z/;
    my ($year, $month, $day, $hour, $minute, $second) = ($1, $2, $3, $4, $5, $6);
    die "Invalid GeneralizedTime\n" if $tag == 0x18 && $year < 2050;
    return timegm($second, $minute, $hour, $day, $month - 1, $year);
}

# Only exact DER name matches are supported. In particular, never display
# a DN from the wire or extract a common name for hostname validation.
my sub name ($tbs) {
    my $der = $tbs->take(0x30);
    die "Oversized certificate name\n" if length($der) > 4096;
    my $rdns = Perl::Standalone::TLS::DER->new($der);
    while ($rdns->more) {
        my $set = $rdns->sequence(0x31);
        die "Empty relative distinguished name\n" unless $set->more;
        while ($set->more) {
            my $attr = $set->sequence;
            $attr->oid;
            $attr->take($attr->peek);
            $attr->end;
        }
    }
    return $der;
}

my sub key_usage ($reader) {
    my $bits = $reader->take(3);
    die "Invalid certificate key usage\n" unless length($bits) == 2 || length($bits) == 3;
    my $pad = ord $bits;
    my $last = ord substr($bits, -1);
    die "Invalid certificate key usage bits\n"
        if $pad > 7 || (length($bits) == 3 && $pad != 7)
            || ($last & ((2 << $pad) - 1)) != (1 << $pad);
    return ord substr($bits, 1, 1);
}

my sub extensions ($cert, $explicit) {
    my $extensions = $explicit->sequence;
    $explicit->end;
    die "Empty certificate extensions\n" unless $extensions->more;
    my %seen;
    while ($extensions->more) {
        die "Too many certificate extensions\n" if keys(%seen) >= 128;
        my $extension = $extensions->sequence;
        my $oid = $extension->oid;
        die "Duplicate certificate extension\n" if $seen{$oid}++;
        my $critical = $extension->flag;
        my $value = Perl::Standalone::TLS::DER->new($extension->take(4));
        $extension->end;

        if ($oid eq '551d13') {  # basicConstraints
            my $bc = $value->sequence;
            $cert->{ca} = $bc->flag;
            if ($bc->more) {
                die "pathLenConstraint on non-CA\n" unless $cert->{ca};
                $cert->{path_len} = $bc->number;
            }
            $bc->end;
        } elsif ($oid eq '551d0f') {  # keyUsage
            $cert->{usage} = key_usage($value);
        } elsif ($oid eq '551d25') {  # extendedKeyUsage
            my $purposes = $value->sequence;
            my $ok = 0;
            while ($purposes->more) {
                my $purpose = $purposes->oid;
                $ok = 1 if $purpose eq '2b06010505070301' || $purpose eq '551d2500';
            }
            die "Certificate does not allow server authentication\n" unless $ok;
        } elsif ($oid eq '551d11') {  # subjectAltName
            $cert->{names} = Perl::Standalone::TLS::PKIX::subject_alt_names($value->sequence, $critical);
            die "Empty subject requires critical subjectAltName\n"
                if !$critical && !length($cert->{subject});
        } elsif ($oid eq '551d1e') {  # nameConstraints
            $cert->{constraints} = Perl::Standalone::TLS::PKIX::name_constraints($value->sequence);
        } else {
            die "Unsupported critical certificate extension\n" if $critical;
            # Fail closed on TLS Feature (including Must-Staple), policy
            # mappings, policy constraints and inhibitAnyPolicy.
            die "Unsupported certificate restriction\n"
                if $oid eq '2b06010505070118' || $oid eq '551d21'
                    || $oid eq '551d24' || $oid eq '551d36';
            next;
        }
        $value->end;
    }
}

my sub certificate ($bytes, $anchor = 0) {
    die "Invalid certificate size\n"
        if !defined($bytes) || ref($bytes) || !length($bytes) || length($bytes) > 65536;
    die "Expected DER certificate bytes\n" unless utf8::downgrade($bytes, 1);
    my $outer = Perl::Standalone::TLS::DER->new($bytes);
    my $body = $outer->sequence;
    $outer->end;
    my $signed = $body->take(0x30, 1);
    my $algorithm = $body->take(0x30);
    my $signature = $body->octets;
    $body->end;

    my $tbs = Perl::Standalone::TLS::DER->new($signed)->sequence;
    my $version = $tbs->sequence(0xa0);
    die "Only X.509 v3 certificates are supported\n" unless $version->number == 2;
    $version->end;
    # Some locally trusted roots (e.g. Starfield G2) have serial zero.
    # The trust anchor is an input to path validation (RFC 5280 6.1.1).
    my $serial = $tbs->unsigned(20);
    die "Invalid certificate serial number\n" if !$anchor && $serial eq "\0";
    die "Mismatched certificate signature algorithms\n" unless $algorithm eq $tbs->take(0x30);
    my $issuer = name($tbs);
    die "Empty issuer name\n" unless length $issuer;
    my $validity = $tbs->sequence;
    my $from = date($validity);
    my $to = date($validity);
    $validity->end;
    my $subject = name($tbs);
    my $cert = {
        issuer => $issuer, subject => $subject, anchor => $anchor,
        subject_key($tbs->take(0x30, 1)),
        from => $from, to => $to, signed => $signed,
        algorithm => $algorithm, signature => $signature,
        names => [],
    };
    # This profile does not support issuerUniqueID or subjectUniqueID.
    extensions($cert, $tbs->sequence(0xa3)) if $tbs->more;
    $tbs->end;
    die "Empty certificate subject\n" unless length($subject) || $cert->{names}->@*;
    die "CA-only extension on end-entity certificate\n"
        if !$cert->{ca} && ($cert->{constraints} || (($cert->{usage} // 0) & 4));
    return $cert;
}

# Only a peer certificate can be the child of a trust anchor. Compare
# the raw Name bytes just as _build_path does. This is only a filter:
# every candidate still goes through the full certificate parser.
my sub root_subject ($bytes) {
    my $tbs = Perl::Standalone::TLS::DER->new($bytes)->sequence->sequence;
    $tbs->take(0xa0);  # version (only v3 is supported)
    $tbs->take(2);     # serialNumber
    $tbs->take(0x30);  # signature
    $tbs->take(0x30);  # issuer
    $tbs->take(0x30);  # validity
    return $tbs->take(0x30);
}

my sub read_roots ($path, @peers) {
    my %wanted = map { $_->{issuer} => 1 } @peers;
    die "A CA bundle file is required\n" unless defined($path) && !ref($path) && length($path);
    open my $fh, '<:raw', $path or die "Cannot open CA bundle: $!\n";
    my $pem = '';
    while (1) {
        my $n = read $fh, $pem, 65536, length $pem;
        die "Cannot read CA bundle: $!\n" unless defined $n;
        last unless $n;
        die "Oversized CA bundle\n" if length($pem) > 16 * 1024 * 1024;
    }
    close $fh or die "Cannot close CA bundle: $!\n";

    my %roots;
    my $unrelated = 0;
    while ($pem =~ m{^-----BEGIN CERTIFICATE-----[ \t]*\r?\n([A-Za-z0-9+/=\r\n \t]+)^-----END CERTIFICATE-----[ \t]*\r?$}mg) {
        my $base64 = $1;
        $base64 =~ s/\s+//g;
        next if length($base64) > 90000;
        my $bytes = decode_base64($base64);
        next unless encode_base64($bytes, '') eq $base64;
        # Bundles may contain unsupported algorithms and legacy CAs.
        my $subject = eval { root_subject($bytes) };
        next unless defined $subject;
        unless ($wanted{$subject}) {
            $unrelated = 1;
            next;
        }
        my $cert = eval { certificate($bytes, 1) };
        next unless $cert && $cert->{ca};
        push $roots{$cert->{subject}}->@*, $cert;
    }
    die "No supported trust anchors in CA bundle\n" unless keys %roots || $unrelated;
    return \%roots;
}

my sub check_time ($cert, $now) {
    die "Certificate not yet valid\n" if $now < $cert->{from};
    die "Certificate expired\n" if $now > $cert->{to};
}

my sub check_issuer ($issuer, $below, $state) {
    check_time($issuer, $state->{now});
    die "Issuer is not a CA\n" unless $issuer->{ca} && length($issuer->{subject});
    die "Issuer key usage does not allow certificate signing\n"
        if defined($issuer->{usage}) && !($issuer->{usage} & 4);
    my $intermediates = 0;
    for my $child ($below->@*) {
        next if $child->{ca} && $child->{subject} eq $child->{issuer};
        ++$intermediates if $child->{ca};
        Perl::Standalone::TLS::PKIX::check_constraints(
            $issuer->{constraints}, $child->{names}, \$state->{comparisons},
        ) if $issuer->{constraints};
    }
    die "Certificate path length constraint exceeded\n"
        if defined($issuer->{path_len}) && $issuer->{path_len} < $intermediates;
}

my sub verify_issuer_signature ($issuer, $method, $hash, $message, $signature) {
    if ($method eq 'ecdsa') {
        die "Expected an ECDSA issuer key\n" if $issuer->{key_type} eq 'rsa';
        return Perl::Standalone::TLS::EC::verify(ec_key($issuer), $hash, $message, $signature);
    }
    die "Expected an RSA issuer key\n" unless $issuer->{key_type} eq 'rsa';
    return Perl::Standalone::TLS::RSA::verify_pss($issuer->{key}, $hash, $message, $signature)
        if $method eq 'pss';
    return Perl::Standalone::TLS::RSA::verify_pkcs1($issuer->{key}, $hash, $message, $signature)
        if $method eq 'pkcs1';
    die "Unsupported certificate signature algorithm\n";
}

# Try local anchors before cross-signed or unordered intermediates. Never
# infer trust from a peer's self-signature, CA bit or distinguished name.
sub _build_path ($path, $state) {
    my $child = $path->[-1];
    my ($method, $hash) = certificate_algorithm($child->{algorithm});
    my $error = "Untrusted certificate or missing intermediate\n";
    for my $issuer (($state->{issuers}{$child->{issuer}} // [])->@*) {
        next if grep { $_ == $issuer } $path->@*;
        die "Too many certificate path attempts\n" if --$state->{attempts} < 0;
        my $valid = eval {
            check_issuer($issuer, $path, $state);
            verify_issuer_signature($issuer, $method, $hash, $child->{signed}, $child->{signature})
                or die "Invalid certificate signature\n";
            _build_path([$path->@*, $issuer], $state) unless $issuer->{anchor};
            1;
        };
        return if $valid;
        $error = $@;
    }
    die $error;
}

sub verify_chain ($chain, $hostname, $ca_file, $epoch) {
    die "Expected 1 to 10 peer certificates\n"
        unless ref($chain) eq 'ARRAY' && $chain->@* && $chain->@* <= 10;
    die "Invalid verification time\n"
        unless defined($epoch) && $epoch =~ /\A[0-9]+(?:\.[0-9]+)?\z/;
    my ($leaf, @others) = map { certificate($_) } $chain->@*;
    check_time($leaf, $epoch);
    die "Server certificate cannot be a CA\n" if $leaf->{ca};
    die "Server key usage does not allow digital signatures\n"
        if defined($leaf->{usage}) && !($leaf->{usage} & 128);
    Perl::Standalone::TLS::PKIX::check_identity($leaf->{names}, $hostname);
    my $issuers = read_roots($ca_file, $leaf, @others);
    push $issuers->{$_->{subject}}->@*, $_ for @others;
    _build_path([$leaf], {
        now => $epoch, issuers => $issuers, comparisons => 100000, attempts => 32,
    });
    ec_key($leaf) unless $leaf->{key_type} eq 'rsa';
    return $leaf;
}

# Unlike X.509, TLS 1.3 binds each ECDSA signature scheme to one curve
# and forbids PKCS#1 v1.5 signatures in CertificateVerify.
my %tls_signatures = (
    0x0403 => ['p256', 'sha256'],
    0x0503 => ['p384', 'sha384'],
    0x0804 => ['rsa', 'sha256'],
    0x0805 => ['rsa', 'sha384'],
    0x0806 => ['rsa', 'sha512'],
);

sub verify_signature ($leaf, $message, $signature, $scheme = 0x0804) {
    my $profile = $tls_signatures{$scheme} // die "Unsupported CertificateVerify scheme\n";
    my ($key_type, $hash) = $profile->@*;
    die "CertificateVerify key type mismatch\n" unless $leaf->{key_type} eq $key_type;
    return Perl::Standalone::TLS::RSA::verify_pss($leaf->{key}, $hash, $message, $signature)
        if $key_type eq 'rsa';
    return Perl::Standalone::TLS::EC::verify($leaf->{key}, $hash, $message, $signature);
}

1;
