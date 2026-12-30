use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Perl::Standalone::Native::Image qw(read_image write_module);

die "Usage: $0 target ...\n" unless @ARGV;
for my $target (@ARGV) {
    my $bytes = read_image($target, "native-build/tls-$target");
    die "Missing TLS entry point for $target\n" if index($bytes, "pptls_v1\0") < 0;
    write_module('Perl::Standalone::TLS::Native::Images', 'native-build/lib',
        $target, $bytes, "# rustls and AWS-LC. See THIRD_PARTY_NOTICES.\n");
}
