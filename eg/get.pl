use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use HTTP::Tiny;

die "Load the skaji/HTTP-Tiny fork with -I before running this example\n"
    unless HTTP::Tiny->can('SSL_backend');

my $http = HTTP::Tiny->new(
    SSL_backend  => 'Perl::Pure::TLS',
    verify_SSL   => 1,
    max_redirect => 0,
);

for my $host (qw(github.com google.com)) {
    my $res = $http->get("https://$host/");
    die "GET https://$host/ failed: $res->{content}\n" if $res->{status} == 599;
    say "$host $res->{status} $res->{reason}";
}
