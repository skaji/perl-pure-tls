use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Loopback;

use File::Basename qw(dirname);
use File::Spec;
use File::Temp;
use IPC::Open2 qw(open2);
use JSON::PP qw(decode_json);
use Test::More ();

my sub build_server ($dir) {
    my $source = File::Spec->rel2abs(
        File::Spec->catfile(dirname(__FILE__), '..', '..', 'develop', 'server.go')
    );
    Test::More::plan(skip_all => 'loopback fixture requires a source checkout') unless -f $source;
    my $exe = $^O eq 'MSWin32' ? 'go.exe' : 'go';
    Test::More::plan(skip_all => 'Go is required for the loopback fixture')
        unless grep { -x File::Spec->catfile($_, $exe) } File::Spec->path;

    # The fixture only imports Go standard library packages. Keep tests offline.
    local $ENV{GOTOOLCHAIN} = 'local';
    local $ENV{GOPROXY} = 'off';
    local $ENV{GOWORK} = 'off';
    open my $go, '-|', $exe, 'version' or die "Cannot run go version: $!";
    my $version = <$go> // die "Cannot determine Go version";
    close $go or die "go version failed";
    Test::More::plan(skip_all => 'Go 1.18 or later is required for the loopback fixture')
        if $version =~ /\bgo1\.(\d+)/ && $1 < 18;
    # Run the server directly so the pipe handles belong to one child.
    my $server = File::Spec->catfile($dir, $^O eq 'MSWin32' ? 'server.exe' : 'server');
    system($exe, 'build', '-o', $server, $source) == 0 or die "Cannot build Go fixture";
    return $server;
}

sub start ($class, $server = $ENV{STANDALONE_TLS_FIXTURE}) {
    Test::More::plan(skip_all => 'the TLS client requires /dev/urandom on Unix')
        unless $^O eq 'MSWin32' || -r '/dev/urandom';
    my $dir = File::Temp->newdir;
    if (defined $server) {
        # Benchmarks may be run on a guest without the Go toolchain.
        $server = File::Spec->rel2abs($server);
        die "Invalid Go fixture" unless -f $server && -x _;
    } else {
        $server = build_server($dir);
    }
    my $ca = File::Spec->catfile($dir, 'ca.pem');
    my $pid = open2(my $reader, my $writer, $server, $ca);
    binmode $reader, ':raw' or die "Cannot read fixture pipe as bytes: $!";
    binmode $writer, ':raw' or die "Cannot write fixture pipe as bytes: $!";
    my $self = bless {
        dir => $dir, ca => $ca, pid => $pid, reader => $reader, writer => $writer,
    }, $class;
    my $ports = <$reader> // die "Go fixture failed to start";
    $self->{ports} = decode_json($ports);
    return $self;
}

sub ca_file ($self) {
    return $self->{ca};
}

sub port ($self, $case = 'valid') {
    return $self->{ports}{$case} // die "Unknown fixture case: $case";
}

sub url ($self, $case = 'valid') {
    return 'https://localhost:' . $self->port($case) . '/';
}

sub requests ($self) {
    local $SIG{PIPE} = 'IGNORE';
    my ($reader, $writer) = $self->@{qw(reader writer)};
    print {$writer} "count\n" or die "Cannot query Go fixture: $!";
    my $line = <$reader> // die "Go fixture stopped";
    die "Invalid request count from Go fixture" unless $line =~ /\A[0-9]+\r?\n\z/;
    return 0 + $line;
}

sub DESTROY ($self) {
    local ($!, $?);
    local $SIG{PIPE} = 'IGNORE';
    # On Windows an inherited pipe handle can keep EOF from reaching the child.
    print { $self->{writer} } "quit\n";
    close $self->{writer};
    close $self->{reader};
    waitpid $self->{pid}, 0;
}

1;
