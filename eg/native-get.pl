use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Getopt::Long qw(GetOptions);
use HTTP::Tiny;
use Perl::Pure::TLS;
use Perl::Pure::TLS::Native;

my ($native, $pure, $peer, $check);
die "Usage: $0 [--native | --pure] [--peer IP] [--check | https://host/path]\n"
    unless GetOptions('native' => \$native, 'pure' => \$pure, 'peer=s' => \$peer, 'check' => \$check)
        && !($native && $pure) && ($check ? !@ARGV : @ARGV == 1 && $ARGV[0] =~ m{\Ahttps://}i);
die "Load the HTTP::Tiny fork first\n" unless HTTP::Tiny->can('SSL_backend');
Perl::Pure::TLS::Native->disable if $pure;
Perl::Pure::TLS::Native->enable if $native;
my $active = Perl::Pure::TLS::Native::for_connection();
say STDERR 'TLS records and X25519: ' . ($active ? 'native' : 'perl');
exit if $check;

my $http = HTTP::Tiny->new(
    SSL_backend => 'Perl::Pure::TLS', verify_SSL => 1, max_redirect => 0,
    proxy => undef, http_proxy => undef, https_proxy => undef,
);
my $res = $http->get($ARGV[0], defined($peer) ? { peer => $peer } : {});
die $res->{content} if $res->{status} == 599;
die "GET failed: $res->{status} $res->{reason}\n" unless $res->{success};
binmode STDOUT, ':raw' or die "Set output mode: $!";
print $res->{content} or die "Write response: $!";
close STDOUT or die "Close output: $!";
