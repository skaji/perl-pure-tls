use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Pure::TLS::Client;
use Perl::Pure::TLS::Native;

# Exercise the policy on every platform without loading a native image.
my $native = 'Perl::Pure::TLS::Native';
my $attempts = 0;
my sub connect_client () {
    no warnings 'redefine';
    local *Perl::Pure::TLS::Random::bytes = sub { return 'x' x 64 };
    return Perl::Pure::TLS::Client->new('example.org', 'unused');
}

{
    no warnings qw(once redefine);
    local $INC{'Perl/Pure/TLS/Native/Crypto.pm'} = __FILE__;
    local *Perl::Pure::TLS::Native::Crypto::new = sub { ++$attempts; die "load failed\n" };
    ok !connect_client()->{crypto}, 'automatic initialization can fall back to Perl';
    ok !connect_client()->{crypto}, 'later connections keep Perl';
    is $attempts, 1, 'only one automatic attempt';
    ok !$native->try_enable, 'explicit optional initialization can retry';
    is $attempts, 2, 'explicit retry attempted';
    eval { $native->enable };
    like $@, qr/load failed/, 'required initialization fails visibly';

    local *Perl::Pure::TLS::Native::Crypto::new = sub { bless {}, $_[0] };
    local *Perl::Pure::TLS::Native::Crypto::self_test = sub { die "self-test failed\n" };
    ok !$native->try_enable, 'failed self-test makes the accelerator unavailable';
    ok !Perl::Pure::TLS::Native::backend(), 'never publish a partially initialized backend';
    eval { $native->enable };
    like $@, qr/self-test failed/, 'required initialization reports the self-test failure';

    local *Perl::Pure::TLS::Native::Crypto::self_test = sub { 1 };
    ok $native->try_enable, 'explicit retry can recover after the failed probe';
    ok Perl::Pure::TLS::Native::backend(), 'publish the tested backend';
    ok $native->disable, 'disable after activation';
    ok !connect_client()->{crypto}, 'disable suppresses automatic initialization';
    ok $native->enable, 'explicit enable overrides disable';
}

$native->disable;
{
    local @INC = (sub {
        die "Can't locate $_[1]\n" if $_[1] eq 'Perl/Pure/Native.pm';
        return;
    }, @INC);
    ok !$native->try_enable, 'Perl::Pure::Native is optional';
    ok !connect_client()->{crypto}, 'use Perl without the native runtime';
    eval { $native->enable };
    like $@, qr{Perl/Pure/Native\.pm}, 'explicit enable identifies the missing dependency';
    ok !exists $INC{'Perl/Pure/TLS/Native/Images.pm'}, 'skip TLS images without a loader';
}

done_testing;
