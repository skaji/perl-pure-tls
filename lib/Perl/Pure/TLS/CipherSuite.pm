use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::CipherSuite;

use Exporter 'import';
use Perl::Pure::TLS::AESGCM ();
use Perl::Pure::TLS::ChaCha20Poly1305 ();
use Perl::Pure::TLS::Native ();

our @EXPORT_OK = qw(cipher_suite offered_suites);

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

sub cipher_suite ($id, $crypto = Perl::Pure::TLS::Native::backend()) {
    for my $suite (@suites) {
        next unless $suite->{id} == $id;
        return $suite unless $crypto;
        # Keep the implementation fixed for the lifetime of the connection.
        my $native = { $suite->%* };
        delete $native->@{qw(prepare batch_limit open_batch)};
        if ($id == 0x1303) {
            $native->{seal} = sub { $crypto->chacha_seal(@_) };
            $native->{open} = sub { $crypto->chacha_open(@_) };
        } elsif ($id == 0x1301 || $id == 0x1302) {
            $native->{seal} = sub { $crypto->seal(@_) };
            $native->{open} = sub { $crypto->open(@_) };
        } else {
            die "Unsupported native cipher suite";
        }
        return $native;
    }
    die "Unsupported TLS cipher suite";
}

1;
