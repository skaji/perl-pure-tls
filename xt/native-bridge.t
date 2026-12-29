use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Config;
use File::Temp ();

plan skip_all => 'Set PURE_TLS_TEST_NATIVE=1 to test the native bridge'
    unless $ENV{PURE_TLS_TEST_NATIVE};

require Perl::Pure::TLS::Native::Bridge;
require Perl::Pure::TLS::Native::Reverse;
my $bridge = 'Perl::Pure::TLS::Native::Bridge';
my $target = Perl::Pure::TLS::Native::Bridge::target();
my $images = Perl::Pure::TLS::Native::Reverse::images();
my ($digest, $data) = $images->{$target}->@*;

eval { $bridge->load('reverse', {}) };
like $@, qr/No native image/, 'unsupported target';
for my $bad (['0' x 64, $data], [$digest, substr($data, 0, 20)]) {
    eval { $bridge->load('reverse', { $target => $bad }) };
    like $@, qr/Corrupt native image/, 'reject corrupt package before loading';
}

# Exercise the file path even on hosts with working memfd. Check cleanup
# while the successfully loaded XSUB is still callable.
my ($path, $invoke);
{
    no warnings 'redefine';
    local *DynaLoader::dl_load_file = sub { $path = $_[0]; die "mapping prohibited\n" };
    eval { $bridge->load('reverse', $images, 'file') };
    like $@, qr/mapping prohibited/, 'dlopen failure propagates';
    ok !-e $path, 'failed load removes temporary image';
}
{
    no warnings 'redefine';
    my $load = \&DynaLoader::dl_load_file;
    local *DynaLoader::dl_load_file = sub {
        return $load->(@_) unless $_[0] =~ m{\A/tmp/};
        $path = $_[0];
        is((stat $path)[2] & 0777, 0600, 'only the owner can access the image');
        return $load->(@_);
    };
    $invoke = $bridge->load('reverse', $images, 'file');
}
ok defined($path) && !-e $path, 'temporary image removed immediately';
is $bridge->load('reverse', $images), $invoke, 'reuse installed operation';
require Perl::Pure::TLS::Native::Images;
my $tls = Perl::Pure::TLS::Native::Images::images();
eval { $bridge->load('reverse', $tls) };
like $@, qr/Missing bridge_v1_reverse/, 'do not confuse operations';
{
    no warnings 'redefine';
    local *DynaLoader::dl_load_file = sub { die "Unexpected second mapping" };
    my $invoke_tls = $bridge->load('tls', $tls);
    is $invoke_tls->('abc'), undef, 'correct image remains usable after failed lookup';
}
is $invoke->(''), '', 'empty output is distinct from failure';
is $invoke->("abc\0\xff"), "\xff\0cba", 'binary bytes';
is $invoke->('x' x 16386), undef, 'operation can decline input';
for my $bad (undef, [], "\x{100}") {
    eval { $invoke->($bad) };
    like $@, qr/requires bytes/, 'reject non-bytes during the callback';
    is $invoke->('ab'), 'ba', 'recover from callback exception';
}

{
    no warnings 'redefine';
    my $collect = \&Perl::Pure::TLS::Native::Bridge::_collect;
    my $depth = 0;
    local *Perl::Pure::TLS::Native::Bridge::_collect = sub {
        $collect->(@_);
        if (!$depth++) {
            is $invoke->('inner'), 'renni', 'nested callback';
            is $invoke->('x' x 16386), undef, 'nested failure';
        }
    };
    is $invoke->('outer'), 'retuo', 'nested call restores the outer bytes';
}

my sub repeated () {
    for (1 .. 1000) {
        my @items = (1, $invoke->('ab'), 2, $invoke->('cd'), 3);
        return 0 unless "@items" eq '1 ba 2 dc 3';
    }
    return 1;
}
ok repeated(), 'repeated calls preserve the surrounding argument stack';
SKIP: {
    skip 'Perl threads unavailable', 2 unless $Config{useithreads} && eval { require threads; 1 };
    my @workers = map { threads->create(\&repeated) } 1 .. 2;
    ok $_->join, 'cloned interpreter and localized buffers' for @workers;
}

done_testing;
