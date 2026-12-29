use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Getopt::Long qw(GetOptions);
use HTTP::Tiny;
use Perl::Standalone::TLS;
use Perl::Standalone::TLS::Native;

my ($peer, $check);
die "Usage: $0 [--peer IP] [--check | https://host/path]\n"
    unless GetOptions('peer=s' => \$peer, 'check' => \$check)
        && ($check ? !@ARGV : @ARGV == 1 && $ARGV[0] =~ m{\Ahttps://}i);
die "Load the HTTP::Tiny fork first\n" unless HTTP::Tiny->can('SSL_backend');
Perl::Standalone::TLS::Native->instance;
say STDERR 'TLS records and X25519: native';
exit if $check;

my $http = HTTP::Tiny->new(
    SSL_backend => 'Perl::Standalone::TLS', verify_SSL => 1, max_redirect => 0,
    proxy => undef, http_proxy => undef, https_proxy => undef,
);
my $res = $http->get($ARGV[0], defined($peer) ? { peer => $peer } : {});
die $res->{content} if $res->{status} == 599;
die "GET failed: $res->{status} $res->{reason}\n" unless $res->{success};
binmode STDOUT, ':raw' or die "Set output mode: $!";
print $res->{content} or die "Write response: $!";
close STDOUT or die "Close output: $!";
