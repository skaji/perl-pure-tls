use v5.24;
use warnings;
use Test::More;

open my $file, '<', 'lib/Perl/Pure/TLS/X25519.pm' or die $!;
my $source = do { local $/; <$file> };
close $file or die $!;
my ($actual) = $source =~ /^(my sub multiply .*?^\})\n\n(?=my sub times_a24 )/ms;

open my $script, '-|', $^X, 'develop/generate-x25519.pl' or die $!;
my $expected = do { local $/; <$script> };
close $script or die "X25519 generator failed";
chomp $expected;
is $actual, $expected, 'X25519 multiplication and squaring match the generator';
done_testing;
