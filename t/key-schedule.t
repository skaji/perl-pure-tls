use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Digest::SHA qw(sha256 hmac_sha256_hex);
use Perl::Standalone::TLS::KeySchedule qw(expand_label handshake_secret master_secret finished);
use lib 't/lib';
use Trace;

# RFC 4231, test case 1. Digest::SHA expects the key last.
is hmac_sha256_hex('Hi There', "\x0b" x 20),
    'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7', 'HMAC-SHA256';
is Digest::SHA::sha256_hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'SHA-256';
for my $n (0, 53, 54, 61, 62, 63) {
    my $data = "\xff\0" . ('A' x $n);
    my $sha = Digest::SHA->new(256);
    $sha->add($_) for split //, $data;
    is $sha->digest, sha256($data), "incremental hash with $n bytes after prefix";
}

my %v = Trace::load();
my $zero = "\0" x 32;
is Perl::Standalone::TLS::HKDF::extract($zero, $zero), $v{early}, 'early secret';
my $hs = handshake_secret($v{shared});
is $hs, $v{handshake}, 'handshake secret';
my $hash = sha256($v{ch}, $v{sh});
is $hash, $v{hello_hash}, 'transcript through ServerHello';
for my $side (qw(c s)) {
    is expand_label($hs, "$side hs traffic", $hash), $v{$side . '_hs'}, "$side handshake traffic";
}
my $master = master_secret($hs);
is $master, $v{master}, 'master secret';
my $before = sha256($v{ch}, $v{sh}, substr($v{flight}, 0, -36));
is finished($v{s_hs}, $before), $v{server_finished}, 'server Finished';
$hash = sha256($v{ch}, $v{sh}, $v{flight});
is $hash, $v{flight_hash}, 'transcript through server Finished';
is finished($v{c_hs}, $hash), $v{client_finished}, 'client Finished';
for my $side (qw(c s)) {
    is expand_label($master, "$side ap traffic", $hash), $v{$side . '_ap'}, "$side application traffic";
}

# Independently computed with Python hmac and hashlib.sha384. Both ECDHE
# groups produce 32-byte inputs even when the selected hash is SHA-384.
my $hs384 = handshake_secret(pack('C*', 0 .. 31), 384);
is unpack('H*', $hs384),
    '03e67b8797b8868b32c737ad09d2454266b47b828fe83999484501c1d0f12bfe'
  . 'fdecf2341ab055c50f8f81a4d91610dd', 'SHA-384 handshake secret';
is unpack('H*', master_secret($hs384)),
    '16d23b35c31232dd08cf8189bfb64942b4232e1b8787e94fa3fbf16413dc38ed'
  . '5a7b3410e633a2cc9c790e22541ffae7', 'SHA-384 master secret';
my $context = Digest::SHA::sha384('test transcript');
my $traffic = expand_label($hs384, 's hs traffic', $context);
is unpack('H*', finished($traffic, $context)),
    'b17fbf29b2fe4b3ca8d6fc0c5acc3f756a0395015b5e410a23c185caef6844a2'
  . '816f7c43ca8be518c3fa94d51c358c71', 'SHA-384 Finished';
ok !eval { finished($traffic, $hash); 1 }, 'reject mismatched transcript hash';
done_testing;
