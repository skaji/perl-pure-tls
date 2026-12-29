use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Pure::TLS::Native;

plan skip_all => 'Set PURE_TLS_TEST_NATIVE=1 to test the native bridge'
    unless $ENV{PURE_TLS_TEST_NATIVE};

my $native = 'Perl::Pure::TLS::Native';
{
    local @INC = (sub {
        die "Can't locate $_[1]\n" if $_[1] eq 'Perl/Pure/Native.pm';
        return;
    }, @INC);
    ok !Perl::Pure::TLS::Native::for_connection(), 'automatic fallback without the runtime';
}
require Perl::Pure::Native;
require Perl::Pure::TLS::Native::Images;
my $target = Perl::Pure::Native::target();
my $images = Perl::Pure::TLS::Native::Images::images();
my ($digest, $data) = $images->{$target}->@*;

{
    no warnings 'redefine';
    local *Perl::Pure::TLS::Native::Images::images = sub { {} };
    eval { $native->enable };
    like $@, qr/No native image/, 'required mode reports a missing TLS image';
    for my $bad (['0' x 64, $data], [$digest, substr($data, 0, 20)]) {
        local *Perl::Pure::TLS::Native::Images::images = sub { +{ $target => $bad } };
        eval { $native->enable };
        like $@, qr/Corrupt native image/, 'reject a corrupt TLS image';
        ok !Perl::Pure::TLS::Native::backend(), 'failed startup leaves the Perl backend active';
    }
}

ok $native->enable('file'), 'retry with the real TLS image via the file loader';
my $lib = Perl::Pure::Native->load($images);
my $invoke = $lib->function('pptls_transform');
is $invoke, Perl::Pure::TLS::Native::backend()->{invoke}, 'TLS uses the shared native binding';
is $invoke->(''), undef, 'reject a missing operation';
is $invoke->("\xff"), undef, 'reject an unknown operation';
Perl::Pure::TLS::Native::backend()->self_test;
pass 'native operations still work after a rejected request';

done_testing;
