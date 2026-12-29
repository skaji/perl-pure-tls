use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::CipherSuite;

use Exporter 'import';
use Perl::Pure::TLS::AESGCM ();
use Perl::Pure::TLS::ChaCha20Poly1305 ();

our @EXPORT_OK = qw(cipher_suite offered_suites receive_suite);

# In preference order. Prefer AES-128-GCM for its bulk throughput.
# Use the same entries to build the offer, validate the server's
# selection and drive the transcript and record protection.
my @suites = (
    {
        id => 0x1301, name => 'TLS_AES_128_GCM_SHA256', bits => 256, key_size => 16,
        prepare => sub ($key) { Perl::Pure::TLS::AESGCM->new($key) },
        seal => \&Perl::Pure::TLS::AESGCM::seal,
        open => \&Perl::Pure::TLS::AESGCM::open,
        batch_limit => \&Perl::Pure::TLS::AESGCM::batch_limit,
        open_batch => \&Perl::Pure::TLS::AESGCM::open_batch,
    },
    {
        id => 0x1303, name => 'TLS_CHACHA20_POLY1305_SHA256', bits => 256, key_size => 32,
        seal => \&Perl::Pure::TLS::ChaCha20Poly1305::seal,
        open => \&Perl::Pure::TLS::ChaCha20Poly1305::open,
    },
    {
        id => 0x1302, name => 'TLS_AES_256_GCM_SHA384', bits => 384, key_size => 32,
        prepare => sub ($key) { Perl::Pure::TLS::AESGCM->new($key) },
        seal => \&Perl::Pure::TLS::AESGCM::seal,
        open => \&Perl::Pure::TLS::AESGCM::open,
        batch_limit => \&Perl::Pure::TLS::AESGCM::batch_limit,
        open_batch => \&Perl::Pure::TLS::AESGCM::open_batch,
    },
);

sub offered_suites () { return map { $_->{id} } @suites }

# Keep the shared suite and the writer's prepared Perl key intact.
# The reader retains its selected implementation across KeyUpdate.
our $aes128_open;
sub receive_suite ($suite) {
    return $suite unless $aes128_open && $suite->{id} == 0x1301;
    my $reader = { $suite->%*, open => $aes128_open };
    delete $reader->@{qw(prepare batch_limit open_batch)};
    return $reader;
}

sub cipher_suite ($id) {
    for my $suite (@suites) {
        return $suite if $suite->{id} == $id;
    }
    die "Unsupported TLS cipher suite";
}

1;
