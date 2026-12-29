use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Pure::TLS::Native;

plan skip_all => 'Set PURE_TLS_TEST_NATIVE=1 to repeat vectors against the embedded binary'
    unless $ENV{PURE_TLS_TEST_NATIVE};

Perl::Pure::TLS::Native->enable;
local $ENV{EXTENDED_TESTING} = 1;
for my $test (qw(x25519 record retry loopback)) {
    subtest $test => sub {
        my $result = do "./t/$test.t";
        die $@ if $@;
        die "Read $test.t: $!" unless defined $result;
    };
}
done_testing;
