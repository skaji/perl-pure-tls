use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use File::Temp qw(tempdir);
use JSON::PP qw(decode_json);
use MIME::Base64 qw(decode_base64 encode_base64);
use Perl::Pure::TLS::X509;

# Go-generated, independently signed certificates. Every negative path
# validation case has a matching signature unless the test says otherwise.
open my $file, '<:raw', 't/x509/fixtures.json' or die $!;
my $fixtures = decode_json(do { local $/; <$file> });
my %der = map { $_ => decode_base64($fixtures->{$_}) } keys %$fixtures;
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
    return Perl::Pure::TLS::X509::verify_chain(
        $chain, $args{host} // $host, $args{ca} // $ca, $args{time} // $now,
    );
}

my sub rejects ($label, $error, %args) {
    eval { verify(%args) };
    like $@, $error, $label;
}

my $leaf = verify();
ok $leaf, 'authenticate a SHA-256 leaf through a SHA-384 intermediate';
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
    ok !eval { Perl::Pure::TLS::PKIX::identity($invalid); 1 }, 'invalid reference identity';
}
ok !eval { Perl::Pure::TLS::PKIX::check_identity([['dns', '192.0.2.1']], '192.0.2.1'); 1 },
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
    my ($name, $error) = @$case;
    rejects $name, $error, chain => [$der{leaf}, $der{$name}];
}
for my $case (
    ['no-sign', qr/digital signatures/],
    ['leaf-eku', qr/server authentication/],
    ['unknown', qr/critical certificate extension/],
    map { [$_, qr/name constraints/] }
        qw(bad.example.test other.test example.test 192.0.2.128 192.0.3.1 2001:db9::1),
) {
    my ($name, $error) = @$case;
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

my $message = "CertificateVerify\x00test";
ok Perl::Pure::TLS::X509::verify_signature($leaf, $message, $der{salt32}),
    'Go RSA-PSS signature with SHA-256, MGF1-SHA256 and 32 bytes of salt';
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
    my ($name, $text, $signature) = @$case;
    eval { Perl::Pure::TLS::X509::verify_signature($leaf, $text, $signature) };
    like $@, qr/RSA/, "reject RSA-PSS $name";
}

done_testing;
