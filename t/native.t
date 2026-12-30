use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Perl::Standalone::TLS::Client;
use Perl::Standalone::TLS::Native;

my $class = 'Perl::Standalone::TLS::Native';
my $target = Perl::Standalone::Native::target();
my $images = 'Perl::Standalone::TLS::Native::Images';
my $file = "Perl/Standalone/TLS/Native/Images/$target.pm";
my $module = "$images\::$target";

my sub start () {
    return Perl::Standalone::TLS::Client->new('example.org', 't/data/root.pem');
}

# Failure to initialize must stop the connection before ClientHello.
{
    eval { local @INC = (); start() };
    like $@, qr/\Q$file\E/, 'report the missing target';
}
require $file;
{
    no strict 'refs';
    no warnings 'redefine';
    my $image = $module->can('image')->();
    local *{"$module\::image"} = sub { +{ %$image, target => 'other' } };
    eval { start() };
    like $@, qr/Expected native image for \Q$target\E/, 'reject a mismatched target';
    local *{"$module\::image"} = sub { +{ %$image, data => substr($image->{data}, 0, 20) } };
    eval { start() };
    like $@, qr/Corrupt native image/, 'reject a corrupt TLS image';
}

{
    no warnings 'redefine';
    local *Perl::Standalone::TLS::Native::call = sub { die "self-test failed\n" };
    eval { $class->instance('file') };
    like $@, qr/self-test failed/, 'reject a failed startup check';
    eval { start() };
    like $@, qr/self-test failed/, 'never cache a binding after failed startup';
}

my $native = $class->instance;
is $class->instance, $native, 'cache the working binding';
is_deeply [grep { m{^Perl/Standalone/TLS/Native/Images/} } keys %INC], [$file], 'only the host image';

my $client = start();
my $id = $client->{id};
my $other = start();
isnt $id, $other->{id}, 'distinct handles';
ok length($client->drain), 'ClientHello queued';
is $client->drain, '', 'output consumed';
eval { $client->write('x') };
like $@, qr/Invalid TLS operation/, 'no application write before authentication';
undef $client;
eval { $native->call("D$id") };
like $@, qr/Invalid TLS handle/, 'destroy releases native state';
ok length($other->drain), 'another connection remains live';
eval { $native->call('D') };
like $@, qr/Missing TLS handle/, 'reject short commands';
eval { $native->call('F' . $other->{id} . pack('N', 3), 'x') };
like $@, qr/Invalid TLS offset/, 'reject an out-of-range offset';
done_testing;
