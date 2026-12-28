use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Trace;

sub load () {
    open my $fh, '<', 't/data/rfc8448.txt' or die $!;
    my %v;
    while (<$fh>) {
        next if /^#/;
        my ($name, $hex) = split;
        $v{$name} = pack 'H*', $hex;
    }
    return %v;
}

1;
