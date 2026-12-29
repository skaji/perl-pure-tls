use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::PKIX;

use experimental qw(bitwise);
use Socket qw(AF_INET AF_INET6 inet_pton);

# Accept DNS A-labels only. The caller must convert internationalized
# reference names to ASCII before both address resolution and verification.
my sub dns ($value, $allow_wildcard = 0) {
    die "Invalid DNS name\n" unless length($value) && length($value) <= 253;
    my @labels = split /\./, $value, -1;
    shift @labels if $allow_wildcard && @labels >= 3 && $labels[0] eq '*';
    for my $label (@labels) {
        die "Invalid DNS label\n"
            unless $label =~ /\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/;
    }
    return lc $value;
}

sub identity ($host) {
    die "Invalid TLS hostname\n"
        if !defined($host) || ref($host) || length($host) > 254 || $host =~ /[^\x21-\x7e]/;
    if ($host =~ /:/) {
        $host =~ s/\A\[(.+)\]\z/$1/;
        return ('ip', inet_pton(AF_INET6, $host) // die "Invalid IPv6 address\n");
    }
    $host =~ s/\.\z//;
    if ($host =~ /\A(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*\z/i) {
        # Avoid platform-dependent parsing of abbreviated, octal or
        # hexadecimal addresses by the socket resolver.
        my @parts = split /\./, $host;
        die "Invalid IPv4 address\n"
            unless @parts == 4 && !grep { !/\A(?:0|[1-9][0-9]{0,2})\z/ } @parts;
        return ('ip', inet_pton(AF_INET, $host) // die "Invalid IPv4 address\n");
    }
    return ('dns', dns($host));
}

sub subject_alt_names ($list, $critical) {
    my @names;
    my $count = 0;
    die "Empty subjectAltName\n" unless $list->more;
    while ($list->more) {
        die "Too many subject alternative names\n" if ++$count > 1024;
        my $tag = $list->peek;
        my $value = $list->take($tag);
        if ($tag == 0x82) {
            push @names, ['dns', dns($value, 1)];
        } elsif ($tag == 0x87) {
            die "Invalid IP subjectAltName\n" unless length($value) == 4 || length($value) == 16;
            push @names, ['ip', $value];
        } else {
            die "Unsupported subjectAltName\n" if $critical
                || !grep { $_ == $tag } (0xa0, 0x81, 0xa3, 0xa4, 0xa5, 0x86, 0x88);
        }
    }
    return \@names;
}

# RFC 9525. A Common Name is never an alternative to a subjectAltName.
sub check_identity ($names, $host) {
    my ($kind, $wanted) = identity($host);
    for my $name ($names->@*) {
        next unless $name->[0] eq $kind;
        return if $name->[1] eq $wanted;
        if ($kind eq 'dns' && $name->[1] =~ /\A\*\./) {
            my $wildcard = $wanted =~ s/\A[^.]+\./*./r;
            return if $wildcard eq $name->[1];
        }
    }
    die "Certificate hostname mismatch\n";
}

my sub subtree ($reader) {
    my $tag = $reader->peek;
    my $value = $reader->take($tag);
    # minimum defaults to zero and maximum is unsupported (RFC 5280).
    $reader->end;
    if ($tag == 0x82) {
        my $subdomains_only = $value =~ s/\A\.//;
        return ('dns', [dns($value), $subdomains_only]);
    }
    if ($tag == 0x87) {
        my $size = length($value) / 2;
        die "Invalid IP name constraint\n" unless $size == 4 || $size == 16;
        my ($ip, $mask) = (substr($value, 0, $size), substr($value, $size));
        die "Invalid IP name constraint mask\n" unless unpack('B*', $mask) =~ /\A1*0*\z/;
        return ('ip', [$ip &. $mask, $mask]);
    }
    die "Unsupported certificate name constraint\n";
}

sub name_constraints ($reader) {
    my %rules;
    die "Empty name constraints\n" unless $reader->more;
    for my $set (qw(permitted excluded)) {
        my $tag = $set eq 'permitted' ? 0xa0 : 0xa1;
        next unless $reader->peek == $tag;
        my $list = $reader->sequence($tag);
        die "Empty name constraint list\n" unless $list->more;
        my $count = 0;
        while ($list->more) {
            die "Too many name constraints\n" if ++$count > 1024;
            my ($kind, $rule) = subtree($list->sequence);
            push $rules{$kind}{$set}->@*, $rule;
        }
    }
    $reader->end;
    return \%rules;
}

my sub matches ($kind, $name, $rule, $excluded) {
    if ($kind eq 'ip') {
        my ($net, $mask) = $rule->@*;
        return length($name) == length($net) && ($name &. $mask) eq $net;
    }
    my ($suffix, $subdomains_only) = $rule->@*;
    return 1 if !$subdomains_only && $name eq $suffix;
    return 1 if length($name) > length($suffix)
        && substr($name, -1 - length($suffix)) eq ".$suffix";
    # A wildcard SAN must not span an explicitly excluded host.
    return $excluded && !$subdomains_only && $name =~ /\A\*\./
        && ($suffix =~ s/\A[^.]+\./*./r) eq $name;
}

# Apply this issuer's constraints to every relevant SAN below it, even if
# the caller selected a different SAN from the same certificate.
sub check_constraints ($rules, $names, $budget) {
    for my $entry ($names->@*) {
        my ($kind, $name) = $entry->@*;
        my $sets = $rules->{$kind} or next;
        for my $set (qw(excluded permitted)) {
            my $list = $sets->{$set} or next;
            my $excluded = $set eq 'excluded';
            my $match = 0;
            for my $rule ($list->@*) {
                die "Too many name constraint checks\n" if --$budget->$* < 0;
                next unless matches($kind, $name, $rule, $excluded);
                $match = 1;
                last;
            }
            die "Certificate name constraints violated\n" if $excluded == $match;
        }
    }
}

1;
