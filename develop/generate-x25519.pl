use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

# Print the two unrolled routines in X25519.pm. Run xt/generated-x25519.t
# to compare them with the checked-in source.
my sub products ($square) {
    my @columns;
    for my $i (0 .. 9) {
        my $first = $square ? $i : 0;
        for my $j ($first .. 9) {
            # Limb i starts at ceil(25.5*i). Two odd indices contribute
            # one extra bit. Ten limbs wrap at 2^255 = 19 modulo p.
            my $factor = ($i % 2 && $j % 2) ? 2 : 1;
            $factor *= 19 if $i + $j >= 10;
            $factor *= 2 if $square && $i != $j;
            my $rhs = $square ? '$x' : '$y';
            push $columns[($i + $j) % 10]{$factor}->@*, "\$x$i * $rhs$j";
        }
    }
    for my $column (@columns) {
        my @parts;
        for my $factor (sort { $a <=> $b } keys %$column) {
            my @terms = $column->{$factor}->@*;
            # Split long groups evenly across two lines.
            my $sum = join ' + ', @terms;
            if (@terms > 6) {
                my @first = splice @terms, 0, @terms / 2;
                my $indent = $factor == 1 ? 12 : 16;
                $sum = join(' + ', @first) . "\n" . (' ' x $indent) . '+ ' . join(' + ', @terms);
            }
            push @parts, $factor == 1 ? $sum : "$factor * ($sum)";
        }
        my $line = '        ' . shift @parts;
        for my $part (@parts) {
            if (length($line) + length($part) > 96) {
                say $line;
                $line = ' ' x 11;
            }
            $line .= " + $part";
        }
        say "$line,";
    }
}

for my $name (qw(multiply square)) {
    my $square = $name eq 'square';
    my $args = $square ? '$x' : '$x, $y';
    my $fallback = $square ? 'multiply($x, $x)' : 'multiply32($x, $y)';
    say '' if $square;
    say "my sub $name ($args) {";
    say "    return $fallback unless WIDE;";
    say '';
    say '    use integer;';
    for my $var (split /, /, $args) {
        say '    my (' . join(', ', map { "$var$_" } 0 .. 9) . ") = $var->\@*;";
    }
    say '    return reduce64(';
    products($square);
    say '    );';
    say '}';
}
