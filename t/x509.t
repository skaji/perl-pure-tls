use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use File::Temp qw(tempdir);
use JSON::PP qw(decode_json);
use Math::BigInt;
use MIME::Base64 qw(decode_base64 encode_base64);
use Perl::Standalone::TLS::EC ();
use Perl::Standalone::TLS::RSA ();
use Perl::Standalone::TLS::X509;

# Go-generated, independently signed certificates. Every negative path
# validation case has a matching signature unless the test says otherwise.
open my $file, '<:raw', 't/x509/fixtures.json' or die $!;
my $fixtures = decode_json(do { local $/; <$file> });
my %der = map { $_ => decode_base64($fixtures->{$_}) } keys $fixtures->%*;
my $dir = tempdir(CLEANUP => 1);
my $host = 'api.example.test';
my $now = 1767225600;  # 2026-01-01 UTC

my sub bundle ($id, @keys) {
    my $path = "$dir/$id.pem";
    open my $fh, '>:raw', $path or die $!;
    for my $key (@keys) {
        print {$fh} "-----BEGIN CERTIFICATE-----\r\n",
            encode_base64($der{$key}, "\r\n"), "-----END CERTIFICATE-----\r\n";
    }
    close $fh or die $!;
    return $path;
}

my $ca = bundle('ca', 'root');
my sub verify (%args) {
    my $chain = $args{chain} // [$der{leaf}, $der{issuer}];
    return Perl::Standalone::TLS::X509::verify_chain(
        $chain, $args{host} // $host, $args{ca} // $ca, $args{time} // $now,
    );
}

my sub rejects ($label, $error, %args) {
    eval { verify(%args) };
    like $@, $error, $label;
}

my $leaf = verify();
ok $leaf, 'authenticate a SHA-256 leaf through a SHA-384 intermediate';
# Only the locally supplied trust anchor can have serial zero. Altering
# its serial leaves the trusted subject, key and CA constraints intact.
$der{zero} = $der{root} =~ s/\xa0\x03\x02\x01\x02\x02\x01\x01/\xa0\x03\x02\x01\x02\x02\x01\x00/r;
ok verify(ca => bundle('legacy', 'zero')), 'allow a local trust anchor with serial zero';
rejects 'reject serial zero in peer input', qr/Invalid certificate serial/,
    chain => [@der{qw(leaf issuer zero)}];
ok verify(chain => [@der{qw(leaf root issuer)}]), 'unordered intermediates and redundant root';
ok verify(time => 1709164800), 'notBefore is inclusive';
ok verify(time => 1835395200), 'notAfter is inclusive';
rejects 'not yet valid', qr/not yet valid/, time => 1709164799;
rejects 'expired', qr/expired/, time => 1835395201;

for my $name (qw(API.EXAMPLE.TEST. one.svc.example.test 192.0.2.1 2001:db8::1 [2001:db8::1])) {
    ok verify(host => $name), "matches $name";
}

for my $name (qw(cn-only.example.test svc.example.test x.y.svc.example.test
    api.example.test.other 192.0.2.2 2001:db8::2)) {
    rejects "does not match $name", qr/hostname mismatch/, host => $name;
}
for my $invalid ('', '.', 'a..b', '-api.example.test', '*.svc.example.test',
    "api.example.test\0", "api.example.test\n", 'a' x 64, '127.1', '0x7f000001',
    '[::1', '1:2:3', '192.0.2.999', '0177.0.0.1', '192.0.02.1', "a\x{100}.test") {
    ok !eval { Perl::Standalone::TLS::PKIX::identity($invalid); 1 }, 'invalid reference identity';
}
ok !eval { Perl::Standalone::TLS::PKIX::check_identity([['dns', '192.0.2.1']], '192.0.2.1'); 1 },
    'a DNS SAN cannot authenticate an IP address';

rejects 'no CA file', qr/Cannot open CA bundle/, ca => "$dir/missing";
rejects 'peer root cannot supply trust', qr/No supported trust anchors/,
    ca => bundle('empty'), chain => [@der{qw(leaf issuer root)}];
rejects 'missing intermediate', qr/missing intermediate/, chain => [$der{leaf}];
rejects 'path length excludes intermediate', qr/path length/, ca => bundle('limited', 'pathlen0');
for my $case (
    ['no-cert-sign', qr/issuer key usage/i],
    ['not-ca', qr/not a CA/],
    ['issuer-eku', qr/server authentication/],
    ['expired-issuer', qr/expired/],
    ['wildcard-exclusion', qr/name constraints/],
) {
    my ($name, $error) = $case->@*;
    rejects $name, $error, chain => [$der{leaf}, $der{$name}];
}
for my $case (
    ['no-sign', qr/digital signatures/],
    ['leaf-eku', qr/server authentication/],
    ['unknown', qr/critical certificate extension/],
    map { [$_, qr/name constraints/] }
        qw(bad.example.test other.test example.test 192.0.2.128 192.0.3.1 2001:db9::1),
) {
    my ($name, $error) = $case->@*;
    rejects "reject leaf with $name", $error, chain => [$der{$name}, $der{issuer}];
}
my $bad = $der{leaf};
substr($bad, -1) = chr(ord(substr($bad, -1)) ^ 1);
rejects 'corrupted cert signature', qr/signature/, chain => [$bad, $der{issuer}];
rejects 'truncated DER certificate', qr/Truncated DER/, chain => [substr($der{leaf}, 0, -1)];
rejects 'trailing DER bytes', qr/Trailing DER/, chain => [$der{leaf} . 'x'];
rejects 'no certificates', qr/peer certificates/, chain => [];
rejects 'too many certificates', qr/peer certificates/, chain => [($der{leaf}) x 11];
rejects 'oversized certificate', qr/size/, chain => ['x' x 65537];

# Match the complete encoded SubjectPublicKeyInfo recorded by Go. A
# blocked key must never become usable through a local trust anchor.
for my $role (qw(leaf issuer root)) {
    no warnings 'redefine';
    local *Perl::Standalone::TLS::Distrust::check_spki = sub ($bytes) {
        die "Blocked $role\n" if $bytes eq $der{"spki-$role"};
    };
    my $error = $role eq 'root' ? qr/No supported trust anchors/ : qr/Blocked $role/;
    rejects "enforce distrust on $role SPKI", $error;
}

$der{trailing} = $der{root} . 'x';
rejects 'matching subject still requires valid DER', qr/No supported trust anchors/,
    ca => bundle('trailing', 'trailing');
ok verify(ca => bundle('alternate', 'pathlen0', 'root')), 'try every same-subject root';

my $both = bundle('both', 'ec-root', 'root');
{
    no warnings 'redefine';
    my $points = 0;
    my $keys = 0;
    my $check = \&Perl::Standalone::TLS::Distrust::check_spki;
    local *Perl::Standalone::TLS::Distrust::check_spki = sub ($bytes) {
        ++$keys;
        return $check->($bytes);
    };
    local *Perl::Standalone::TLS::EC::public_key = sub { ++$points; die "Unexpected EC operation\n" };
    ok verify(ca => $both), 'RSA chain in a mixed CA bundle';
    is $keys, 3, 'parse keys only for the leaf, intermediate and matching root';
    is $points, 0, 'unrelated EC roots need no point validation';
}

for my $name (qw(pss256 pss384 pss512 pkcs512)) {
    ok verify(chain => [$der{$name}, $der{issuer}]), "$name certificate signature";
}

# Modify both copies of the signature AlgorithmIdentifier. These changes
# invalidate the TBS signature too, so check the precise rejection cause.
for my $case (
    ['mask algorithm', '010108300d0609', '010109300d0609', qr/mask generation/],
    ['MGF digest', '02010500a203', '02020500a203', qr/mask generation/],
    ['salt length', 'a203020120', 'a20302011f', qr/salt length/],
    ['missing salt', 'a203020120', 'a303020101', qr/DER tag/],
    ['unsupported digest', '02010500a11c', '02040500a11c', qr/PSS digest/],
) {
    my ($name, $from, $to, $error) = $case->@*;
    my $bytes = $der{pss256};
    ($from, $to) = map { pack 'H*', $_ } ($from, $to);
    die "Unexpected PSS fixture" unless ($bytes =~ s/\Q$from\E/$to/g) == 2;
    rejects "invalid RSA-PSS $name", $error, chain => [$bytes, $der{issuer}];
}
my $different = $der{pss384} =~ s/\xa2\x03\x02\x01\x30/\xa2\x03\x02\x01\x20/r;
rejects 'inconsistent AlgorithmIdentifiers', qr/Mismatched certificate signature/,
    chain => [$different, $der{issuer}];

my $p256 = verify(chain => [@der{qw(p256 issuer ec-issuer)}], ca => $both);
ok $p256, 'P-256 leaf and issuer under P-384 root, bypass same-name RSA issuer';
my $p384 = verify(chain => [@der{qw(p384 issuer)}]);
ok $p384, 'P-384 leaf signed by an RSA issuer';
ok verify(chain => [@der{qw(rsa-by-p256 ec-issuer)}], ca => $both),
    'RSA leaf with ECDSA P-256/SHA-384 certificate signature';
ok verify(chain => [$der{'rsa-by-p384'}], ca => $both),
    'RSA leaf with ECDSA P-384/SHA-256 certificate signature';
rejects 'EC issuer cannot verify RSA signature', qr/Expected an RSA issuer/,
    chain => [@der{qw(leaf ec-issuer)}], ca => $both;
rejects 'RSA issuer cannot verify EC signature', qr/Expected an ECDSA issuer/,
    chain => [@der{qw(p256 issuer)}], ca => $both;
my $corrupt = $der{p256};
substr($corrupt, -1) = chr(ord(substr($corrupt, -1)) ^ 1);
rejects 'invalid ECDSA certificate signature', qr/ECDSA signature|DER integer/,
    chain => [$corrupt, $der{'ec-issuer'}], ca => $both;
my $unknown = $der{p256} =~ s/\x2a\x86\x48\xce\x3d\x03\x01\x07/\x2a\x86\x48\xce\x3d\x03\x01\x06/r;
rejects 'unsupported EC named curve', qr/Unsupported EC named curve/,
    chain => [$unknown, $der{'ec-issuer'}], ca => $both;
my $hybrid = $der{p256} =~ s/\x03\x42\x00\x04/\x03\x42\x00\x06/r;
rejects 'hybrid EC point', qr/uncompressed EC public key/,
    chain => [$hybrid, $der{'ec-issuer'}], ca => $both;
my $pss_key = $der{leaf} =~ s/\xf7\x0d\x01\x01\x01\x05\x00/\xf7\x0d\x01\x01\x0a\x05\x00/r;
rejects 'PSS-restricted key cannot be used as rsaEncryption', qr/public key algorithm/,
    chain => [$pss_key, $der{issuer}];
my $rsa_algorithm = pack 'H*', '300d06092a864886f70d01010b0500';
my $ecdsa_extra = pack 'H*', '300d06082a8648ce3d040302020100';
my $parameters = $der{leaf} =~ s/\Q$rsa_algorithm\E/$ecdsa_extra/gr;
rejects 'ECDSA AlgorithmIdentifier with extra parameters', qr/Trailing DER/,
    chain => [$parameters, $der{'ec-issuer'}], ca => $both;

my $message = "CertificateVerify\x00test";
ok Perl::Standalone::TLS::X509::verify_signature($leaf, $message, $der{salt32}),
    'Go RSA-PSS signature with SHA-256, MGF1-SHA256 and 32 bytes of salt';
for my $bits (2049, 2052, 2053, 4096) {
    my $key = Perl::Standalone::TLS::RSA::public_key($der{"rsa-key-$bits"});
    my $sig = $der{"rsa-sig-$bits"};
    ok Perl::Standalone::TLS::RSA::verify_pss($key, 'sha256', $message, $sig),
        "Go RSA-PSS signature with a $bits-bit modulus";
    eval { Perl::Standalone::TLS::RSA::verify_pss($key, 'sha256', 'wrong', $sig) };
    like $@, qr/Invalid RSA-PSS signature/, "reject an altered message at $bits bits";
    next unless $bits == 2049;

    # An odd exponent maps n - 1 to itself. That value fits the modulus
    # width but cannot fit the 256-byte encoded PSS message.
    my $large = $key->{n};
    substr($large, -1) = chr(ord(substr($large, -1)) - 1);
    eval { Perl::Standalone::TLS::RSA::verify_pss($key, 'sha256', $message, $large) };
    like $@, qr/Oversized RSA encoded message/, 'reject a nonzero leading PSS byte';
}
for my $method (qw(accuracy precision)) {
    local ($Math::BigInt::accuracy, $Math::BigInt::precision);
    Math::BigInt->$method(3);
    ok Perl::Standalone::TLS::X509::verify_signature(verify(), $message, $der{salt32}),
        "RSA verification ignores application $method";
    is(Math::BigInt->$method(), 3, "preserve application $method");
}
for my $case (
    ['wrong message', $message . '!', $der{salt32}],
    ['short salt', $message, $der{salt31}],
    ['long salt', $message, $der{salt33}],
    ['truncated signature', $message, substr($der{salt32}, 1)],
    ['overlong signature', $message, "\0" . $der{salt32}],
    ['out-of-range signature', $message, $leaf->{key}{n}],
    ['all-zero signature', $message, "\0" x 256],
    ['wide character in signature', $message, "\x{100}" x 256],
) {
    my ($name, $text, $signature) = $case->@*;
    eval { Perl::Standalone::TLS::X509::verify_signature($leaf, $text, $signature) };
    like $@, qr/RSA/, "reject RSA-PSS $name";
}

for my $case (
    [$p256, 0x0403, 'sig-p256'],
    [$p384, 0x0503, 'sig-p384'],
    [$leaf, 0x0805, 'salt48'],
    [$leaf, 0x0806, 'salt64'],
) {
    my ($cert, $scheme, $id) = $case->@*;
    ok Perl::Standalone::TLS::X509::verify_signature($cert, $message, $der{$id}, $scheme),
        "authenticate CertificateVerify $id";
    eval { Perl::Standalone::TLS::X509::verify_signature($cert, 'wrong', $der{$id}, $scheme) };
    like $@, qr/signature/, "invalid message for $id";
}
for my $case (
    [$p256, 0x0503, 'sig-p256'], [$p384, 0x0403, 'sig-p384'],
    [$p256, 0x0804, 'salt32'], [$leaf, 0x0403, 'sig-p256'],
    [$leaf, 0x0401, 'salt32'], [$leaf, 0x0809, 'salt32'],
    [$leaf, 0x0805, 'salt47'], [$leaf, 0x0805, 'salt49'],
    [$leaf, 0x0806, 'salt63'], [$leaf, 0x0806, 'salt65'],
) {
    my ($cert, $scheme, $id) = $case->@*;
    eval { Perl::Standalone::TLS::X509::verify_signature($cert, $message, $der{$id}, $scheme) };
    like $@, qr/CertificateVerify|RSA-PSS/, sprintf("reject %s for scheme 0x%04x", $id, $scheme);
}

done_testing;
