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
    no warnings 'redefine';
    local *Perl::Standalone::TLS::Random::bytes = sub { return 'x' x 64 };
    return Perl::Standalone::TLS::Client->new('example.org', 'unused');
}

# Failure to initialize must stop the connection before ClientHello.
{
    local $INC{$file} = undef;
    eval { start() };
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
    local *Perl::Standalone::TLS::Native::x25519 = sub { return "\0" x 32 };
    eval { $class->instance('file') };
    like $@, qr/Native X25519 self-test failed/, 'reject an incorrect known answer';
    eval { start() };
    like $@, qr/Native X25519 self-test failed/, 'never cache an untested binding';
}

my $checks = 0;
my $self_test = \&Perl::Standalone::TLS::Native::self_test;
{
    no warnings 'redefine';
    local *Perl::Standalone::TLS::Native::self_test = sub { ++$checks; goto &$self_test };
    for (1 .. 2) {
        my $client = start();
        ok length($client->drain), 'queue ClientHello after successful initialization';
    }
}
is $checks, 1, 'two connections share one successful self-test';

my $lib = Perl::Standalone::Native->load($images);
my $native = $class->instance;
is $class->instance, $native, 'reuse the tested TLS bindings';
is_deeply [grep { m{^Perl/Standalone/TLS/Native/Images/} } keys %INC], [$file], 'only load the host TLS image';
is $native->{x25519}->('x' x 31, 'y' x 33), undef, 'reject unequal X25519 key widths';
is $native->{x25519}->('x' x 32, 'y' x 31), undef, 'reject truncated X25519 peer key';

for my $case (['aes128', 16], ['aes256', 32], ['chacha', 32]) {
    my ($name, $key_len) = @$case;
    my $suffix = $name eq 'chacha' ? '' : '_portable';
    my ($seal, $open) = map { $lib->function2("pptls_${name}_$_$suffix") } qw(seal open);
    my $params = ("\0" x ($key_len + 12)) . pack('Cnn', 23, 0x0303, 17);
    my $sealed = $seal->($params, 'x');
    is $open->($params, $sealed), 'x', "$name record round trip";
    is $seal->($params . 'x', ''), undef, 'reject payload bytes in the prefix';
    is $seal->(substr($params, 0, -1), substr($params, -1) . 'x'), undef,
        'reject a short prefix even when the combined length is valid';
    is $open->($params, 'x' x 15), undef, 'reject a short tag';
    is $seal->($params, 'x' x 16386), undef, 'reject oversized plaintext';
    is $open->($params, 'x' x 16402), undef, 'reject oversized ciphertext';
}
$class->instance->self_test;
pass 'native operations still work after a rejected request';

done_testing;
