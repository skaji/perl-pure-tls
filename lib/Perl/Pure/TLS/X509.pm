use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::X509;

use MIME::Base64 qw(decode_base64 encode_base64);
use Time::Local qw(timegm);
use Perl::Pure::TLS::DER;
use Perl::Pure::TLS::PKIX;
use Perl::Pure::TLS::RSA;

# Full DER AlgorithmIdentifiers including the NULL parameter.
my %signature_hash = (
    pack('H*', '300d06092a864886f70d01010b0500') => 'sha256',
    pack('H*', '300d06092a864886f70d01010c0500') => 'sha384',
);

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
    my $rdns = Perl::Pure::TLS::DER->new($der);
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
        my $value = Perl::Pure::TLS::DER->new($extension->take(4));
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
            $cert->{names} = Perl::Pure::TLS::PKIX::subject_alt_names($value->sequence, $critical);
            die "Empty subject requires critical subjectAltName\n"
                if !$critical && !length($cert->{subject});
        } elsif ($oid eq '551d1e') {  # nameConstraints
            $cert->{constraints} = Perl::Pure::TLS::PKIX::name_constraints($value->sequence);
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

my sub certificate ($bytes) {
    die "Invalid certificate size\n"
        if !defined($bytes) || ref($bytes) || !length($bytes) || length($bytes) > 65536;
    die "Expected DER certificate bytes\n" unless utf8::downgrade($bytes, 1);
    my $outer = Perl::Pure::TLS::DER->new($bytes);
    my $body = $outer->sequence;
    $outer->end;
    my $signed = $body->take(0x30, 1);
    my $algorithm = $body->take(0x30, 1);
    my $signature = $body->octets;
    $body->end;

    my $tbs = Perl::Pure::TLS::DER->new($signed)->sequence;
    my $version = $tbs->sequence(0xa0);
    die "Only X.509 v3 certificates are supported\n" unless $version->number == 2;
    $version->end;
    die "Invalid certificate serial number\n" if $tbs->unsigned(20) eq "\0";
    die "Mismatched certificate signature algorithms\n" unless $algorithm eq $tbs->take(0x30, 1);
    my $issuer = name($tbs);
    die "Empty issuer name\n" unless length $issuer;
    my $validity = $tbs->sequence;
    my $from = date($validity);
    my $to = date($validity);
    $validity->end;
    my $subject = name($tbs);
    my $key = Perl::Pure::TLS::RSA::public_key($tbs->sequence);
    my $cert = {
        issuer => $issuer, subject => $subject, key => $key,
        from => $from, to => $to, signed => $signed,
        hash => $signature_hash{$algorithm}, signature => $signature,
        names => [],
    };
    # This profile does not support issuerUniqueID or subjectUniqueID.
    extensions($cert, $tbs->sequence(0xa3)) if $tbs->more;
    $tbs->end;
    die "Empty certificate subject\n" unless length($subject) || @{$cert->{names}};
    die "CA-only extension on end-entity certificate\n"
        if !$cert->{ca} && ($cert->{constraints} || (($cert->{usage} // 0) & 4));
    return $cert;
}

my sub read_roots ($path) {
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
    while ($pem =~ m{^-----BEGIN CERTIFICATE-----[ \t]*\r?\n([A-Za-z0-9+/=\r\n \t]+)^-----END CERTIFICATE-----[ \t]*\r?$}mg) {
        my $base64 = $1;
        $base64 =~ s/\s+//g;
        next if length($base64) > 90000;
        my $bytes = decode_base64($base64);
        next unless encode_base64($bytes, '') eq $base64;
        # Bundles may contain unsupported algorithms and legacy CAs.
        my $cert = eval { certificate($bytes) };
        next unless $cert && $cert->{ca};
        $cert->{anchor} = 1;
        push @{$roots{$cert->{subject}}}, $cert;
    }
    die "No supported trust anchors in CA bundle\n" unless keys %roots;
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
    for my $child (@$below) {
        next if $child->{ca} && $child->{subject} eq $child->{issuer};
        ++$intermediates if $child->{ca};
        Perl::Pure::TLS::PKIX::check_constraints(
            $issuer->{constraints}, $child->{names}, \$state->{comparisons},
        ) if $issuer->{constraints};
    }
    die "Certificate path length constraint exceeded\n"
        if defined($issuer->{path_len}) && $issuer->{path_len} < $intermediates;
}

# Try local anchors before cross-signed or unordered intermediates. Never
# infer trust from a peer's self-signature, CA bit or distinguished name.
sub _build_path ($path, $state) {
    my $child = $path->[-1];
    die "Unsupported certificate signature algorithm\n" unless $child->{hash};
    my $error = "Untrusted certificate or missing intermediate\n";
    for my $issuer (@{$state->{issuers}{$child->{issuer}} // []}) {
        next if grep { $_ == $issuer } @$path;
        die "Too many certificate path attempts\n" if --$state->{attempts} < 0;
        my $valid = eval {
            check_issuer($issuer, $path, $state);
            Perl::Pure::TLS::RSA::verify_pkcs1(
                $issuer->{key}, $child->{hash}, $child->{signed}, $child->{signature},
            );
            _build_path([@$path, $issuer], $state) unless $issuer->{anchor};
            1;
        };
        return if $valid;
        $error = $@;
    }
    die $error;
}

sub verify_chain ($chain, $hostname, $ca_file, $epoch) {
    die "Expected 1 to 10 peer certificates\n"
        unless ref($chain) eq 'ARRAY' && @$chain && @$chain <= 10;
    die "Invalid verification time\n"
        unless defined($epoch) && $epoch =~ /\A[0-9]+(?:\.[0-9]+)?\z/;
    my ($leaf, @others) = map { certificate($_) } @$chain;
    check_time($leaf, $epoch);
    die "Server certificate cannot be a CA\n" if $leaf->{ca};
    die "Server key usage does not allow digital signatures\n"
        if defined($leaf->{usage}) && !($leaf->{usage} & 128);
    Perl::Pure::TLS::PKIX::check_identity($leaf->{names}, $hostname);
    my $issuers = read_roots($ca_file);
    push @{$issuers->{$_->{subject}}}, $_ for @others;
    _build_path([$leaf], {
        now => $epoch, issuers => $issuers, comparisons => 100000, attempts => 32,
    });
    return $leaf;
}

sub verify_signature ($leaf, $message, $signature) {
    return Perl::Pure::TLS::RSA::verify_pss($leaf->{key}, $message, $signature);
}

1;
