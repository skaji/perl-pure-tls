use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use HTTP::Tiny;
use Perl::Standalone::TLS;

plan skip_all => 'Set STANDALONE_TLS_LIVE=1 for public HTTPS requests' unless $ENV{STANDALONE_TLS_LIVE};
die "Put the HTTP::Tiny fork first in PERL5LIB" unless HTTP::Tiny->can('SSL_backend');

local @INC = (sub {
    die "External TLS backend loaded" if $_[1] =~ m{\A(?:IO/Socket/SSL|Net/SSLeay)\.pm\z};
    return;
}, @INC);
my $http = HTTP::Tiny->new(
    SSL_backend => 'Perl::Standalone::TLS',
    proxy => undef, http_proxy => undef, https_proxy => undef,
    max_redirect => 0, verify_SSL => 1, timeout => 60,
);
ok scalar $http->can_ssl, 'Perl::Standalone::TLS backend available';
my $connect = Perl::Standalone::TLS->can('connect');
my @verified;
{
    no warnings 'redefine';
    local *Perl::Standalone::TLS::connect = sub ($class, %args) {
        my $tls = $connect->($class, %args);
        diag "$args{hostname} negotiated " . $tls->cipher_suite;
        push @verified, [$args{hostname}, $tls->version];
        return $tls;
    };
    for my $host (qw(github.com google.com)) {
        @verified = ();
        my $res = $http->get("https://$host/");
        diag "$host $res->{status} $res->{reason}, " . length($res->{content}) . " bytes";
        is_deeply \@verified, [[$host, 'TLSv1.3']], "verified TLS connection to $host";
        like $res->{status}, qr/\A[23]\d\d\z/, "GET $host" or diag substr($res->{content}, 0, 300);
        is $res->{protocol}, 'HTTP/1.1', 'parsed HTTP/1.1 response';
    }
    $http->max_redirect(3);
    $http->keep_alive(0);
    @verified = ();
    my $res = $http->get('https://google.com/');
    diag "Following Google redirect: $res->{status} $res->{url}";
    is $res->{status}, 200, 'follow Google redirect' or diag substr($res->{content}, 0, 300);
    for my $hop (($res->{redirects} || [])->@*, $res) {
        my ($host) = $hop->{url} =~ m{\Ahttps://([^/:]+)};
        ok defined($host) && grep({ $_->[0] eq $host } @verified),
            "authenticated host for $hop->{url}";
    }
}
ok !$INC{'IO/Socket/SSL.pm'} && !$INC{'Net/SSLeay.pm'}, 'no fallback TLS library';
done_testing;
