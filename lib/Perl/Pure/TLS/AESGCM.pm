use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::AESGCM;

use experimental qw(bitwise);

# One context per traffic key. AES owns keys and layouts and derives H
# with the first counter stream. GHASH uses H and owns basis, rows and seen.
use Perl::Pure::TLS::AESGCM::AES qw(check_key round_keys encrypt_blocks _material batch_material);
use Perl::Pure::TLS::AESGCM::GHASH qw(_ghash);

sub new ($class, $key) {
    check_key($key);
    return bless { keys => [round_keys($key)], seen => 0 }, $class;
}

my sub check_inputs ($key, $nonce, $aad, $data, $tag_length) {
    check_key($key) unless ref($key) eq __PACKAGE__;
    for ($nonce, $aad, $data) {
        die "AES-GCM requires byte strings" if !defined || ref || utf8::is_utf8($_);
    }
    die "AES-GCM requires a 12-byte nonce" if length($nonce) != 12;
    die "AES-GCM authentication failed" if length($data) < $tag_length;
    die "AES-GCM input too large for a TLS record"
        if length($data) - $tag_length + 16 > 16640 || length($aad) > 65535;
}

# AES-128-GCM and AES-256-GCM for TLS 1.3 records. Supply a fresh
# 96-bit nonce for each record under a key.
sub seal ($key, $nonce, $aad, $plaintext) {
    check_inputs($key, $nonce, $aad, $plaintext, 0);
    my $ctx = ref($key) ? $key : __PACKAGE__->new($key);
    my ($mask, $stream) = $ctx->_material($nonce, length($plaintext));
    my $ciphertext = $plaintext ^. $stream;
    return $ciphertext . ($mask ^. $ctx->_ghash($aad, $ciphertext));
}

my sub open_with ($ctx, $mask, $stream, $aad, $ciphertext) {
    my $tag = substr($ciphertext, -16, 16, '');
    my $expected = $mask ^. $ctx->_ghash($aad, $ciphertext);
    die "AES-GCM authentication failed" if unpack('%32C*', $tag ^. $expected);
    return $ciphertext ^. $stream;
}

sub open ($key, $nonce, $aad, $ciphertext) {
    check_inputs($key, $nonce, $aad, $ciphertext, 16);
    my $ctx = ref($key) ? $key : __PACKAGE__->new($key);
    my ($mask, $stream) = $ctx->_material($nonce, length($ciphertext) - 16);
    return open_with($ctx, $mask, $stream, $aad, $ciphertext);
}

# Record sizes include a 16-byte authentication tag.
sub batch_limit ($size) {
    return Perl::Pure::TLS::AESGCM::AES::batch_limit($size - 16);
}

# Prepare the counters together but authenticate one record at a time.
# The caller must be able to stop before a change of traffic keys.
sub open_batch ($ctx, $nonce, $seq, $count, $size) {
    my $length = $size - 16;
    my ($gap, $bytes) = batch_material($ctx, $nonce, $seq, $count, $length);
    return sub ($index, $aad, $ciphertext) {
        # Each lane starts with H, then the tag mask, then the stream.
        my $offset = $index * $gap;
        return open_with($ctx, substr($bytes, $offset + 16, 16),
            substr($bytes, $offset + 32, $length), $aad, $ciphertext);
    };
}

1;
