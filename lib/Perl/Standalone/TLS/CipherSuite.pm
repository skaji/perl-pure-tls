use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::CipherSuite;

use Exporter 'import';
use Perl::Standalone::TLS::Native ();

our @EXPORT_OK = qw(cipher_suite offered_suites);

# In preference order. Prefer AES-128-GCM for its bulk throughput.
# Use the same entries to build the offer, validate the server's
# selection and drive the transcript and record protection.
my @suites = (
    { id => 0x1301, name => 'TLS_AES_128_GCM_SHA256',       bits => 256, key_size => 16 },
    { id => 0x1303, name => 'TLS_CHACHA20_POLY1305_SHA256', bits => 256, key_size => 32 },
    { id => 0x1302, name => 'TLS_AES_256_GCM_SHA384',       bits => 384, key_size => 32 },
);

sub offered_suites () { return map { $_->{id} } @suites }

sub cipher_suite ($id) {
    for my $suite (@suites) {
        next unless $suite->{id} == $id;
        my $crypto = Perl::Standalone::TLS::Native->instance;
        my ($seal, $open) = $id == 0x1303 ? qw(chacha_seal chacha_open) : qw(seal open);
        return {
            $suite->%*,
            seal => sub { $crypto->$seal(@_) },
            open => sub { $crypto->$open(@_) },
        };
    }
    die "Unsupported TLS cipher suite";
}

1;
