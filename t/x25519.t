use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Pure::TLS::X25519 ();

my sub bytes ($hex) { return pack 'H*', $hex }
my sub public_key ($private) { return Perl::Pure::TLS::X25519::public_key($private) }
my sub shared ($private, $peer) { return Perl::Pure::TLS::X25519::shared_secret($private, $peer) }

# RFC 7748, section 5.2
is unpack('H*', shared(
    bytes('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'),
    bytes('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'))),
    'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552', 'scalar multiplication';

is unpack('H*', shared(
    bytes('4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d'),
    bytes('e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493'))),
    '95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957', 'high bit ignored';

my $base = "\x09" . "\0" x 31;
is unpack('H*', public_key($base)),
    '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079', 'one iteration';
if ($ENV{EXTENDED_TESTING}) {
    my ($k, $u) = ($base, $base);
    ($k, $u) = (shared($k, $u), $k) for 1 .. 1000;
    is unpack('H*', $k),
        '684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51', '1000 iterations';
}

# RFC 7748, section 6.1
my $alice = bytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
my $bob   = bytes('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
my $alice_public = public_key($alice);
my $bob_public   = public_key($bob);
is unpack('H*', $alice_public),
    '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a', "Alice's public key";
is unpack('H*', $bob_public),
    'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f', "Bob's public key";
my $secret = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
is unpack('H*', shared($alice, $bob_public)), $secret, "Alice's shared secret";
is unpack('H*', shared($bob, $alice_public)), $secret, "Bob's shared secret";
is ord($alice), 0x77, 'clamping preserves caller input';
my $p_plus_9 = "\xf6" . "\xff" x 30 . "\x7f";
is shared($alice, $p_plus_9), $alice_public, 'noncanonical coordinate reduced modulo p';

# Node.js crypto.diffieHellman with two 32-byte all-ones inputs.
# Ignoring the high bit fills every coordinate limb and gives p + 18.
is unpack('H*', shared("\xff" x 32, "\xff" x 32)),
    '96186d56afdbfeda62f0d07168fa8b142b3d8530e9705fd818cfd33591ea927f',
    'reduce the largest input coordinate';

for my $peer ("\0" x 32, "\1" . "\0" x 31, "\xed" . "\xff" x 30 . "\x7f") {
    eval { shared($alice, $peer) };
    like $@, qr/All-zero/, 'reject all-zero result';
}

for my $invalid (undef, "\0" x 31, "\0" x 33, "\x{100}" x 32) {
    eval { public_key($invalid) };
    like $@, qr/32-byte/, 'reject invalid private key';
    eval { shared($alice, $invalid) };
    like $@, qr/32-byte/, 'reject invalid public key';
}

done_testing;
