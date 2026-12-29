use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::Distrust;

use Digest::SHA qw(sha256_hex);

# SHA-256 of the entire DER SubjectPublicKeyInfo. A new serial number or
# issuer does not rehabilitate a compromised key. This list is shipped with
# the module and is independent of the caller's PEM bundle.
my %blocked = map { $_ => 1 } qw(
    ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105
    49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f
    e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41
    5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0
    43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b
    63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8
    ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6
    92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30
);

# Eight eMudhra intermediates from https://go.dev/issue/82345 (October 2026).
sub check_spki ($der) {
    die "Distrusted certificate public key\n" if $blocked{sha256_hex($der)};
    return 1;
}

1;
