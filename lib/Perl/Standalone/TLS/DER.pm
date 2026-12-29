use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Standalone::TLS::DER;

# A forward-only reader for the subset of DER needed by X.509. A child
# reader can never consume a sibling's bytes. Call end on every reader.
sub new ($class, $bytes) {
    return bless { bytes => $bytes, pos => 0 }, $class;
}

sub more ($self) {
    return $self->{pos} < length $self->{bytes};
}

sub peek ($self) {
    return $self->more ? ord(substr($self->{bytes}, $self->{pos}, 1)) : -1;
}

sub end ($self) {
    die "Trailing DER data\n" if $self->more;
}

sub take ($self, $tag, $encoded = 0) {
    my $start = $self->{pos};
    my $limit = length $self->{bytes};
    die "Truncated DER header\n" if $limit - $start < 2;
    die "Unexpected DER tag\n" if $self->peek != $tag || ($tag & 31) == 31;
    my $length = ord substr($self->{bytes}, $start + 1, 1);
    my $pos = $start + 2;
    if ($length & 128) {
        my $n = $length & 127;
        die "Invalid DER length\n" unless $n && $n <= 3 && $n <= $limit - $pos;
        die "Non-minimal DER length\n" unless ord substr($self->{bytes}, $pos, 1);
        $length = unpack 'N', ("\0" x (4 - $n)) . substr($self->{bytes}, $pos, $n);
        die "Non-minimal DER length\n" if $length < 128;
        $pos += $n;
    }
    die "Truncated DER value\n" if $length > $limit - $pos;
    $self->{pos} = $pos + $length;
    return $encoded ? substr($self->{bytes}, $start, $self->{pos} - $start)
                    : substr($self->{bytes}, $pos, $length);
}

sub sequence ($self, $tag = 0x30) {
    return __PACKAGE__->new($self->take($tag));
}

# Use the canonical bytes as an identifier, avoiding integer conversions
# of arbitrary-length OID components.
sub oid ($self) {
    my $bytes = $self->take(6);
    die "Invalid DER object identifier\n"
        unless length($bytes) && length($bytes) <= 64
            && $bytes !~ /(?:\A|[\x00-\x7f])\x80|[\x80-\xff]\z/;
    return unpack 'H*', $bytes;
}

sub unsigned ($self, $max_length = undef) {
    my $bytes = $self->take(2);
    # A length bound on the DER INTEGER includes its positive sign octet.
    die "Oversized DER integer\n" if defined($max_length) && length($bytes) > $max_length;
    die "Invalid non-negative DER integer\n"
        if !length($bytes) || $bytes =~ /\A(?:[\x80-\xff]|\x00[\x00-\x7f])/;
    return length($bytes) > 1 && !ord($bytes) ? substr($bytes, 1) : $bytes;
}

sub number ($self) {
    my $bytes = $self->unsigned;
    die "Oversized DER integer\n" if length($bytes) > 4;
    return unpack 'N', ("\0" x (4 - length $bytes)) . $bytes;
}

# BOOLEAN DEFAULT FALSE must be omitted unless true.
sub flag ($self) {
    return 0 if $self->peek != 1;
    die "Invalid DER flag\n" unless $self->take(1) eq "\xff";
    return 1;
}

sub octets ($self) {
    my $bits = $self->take(3);
    die "Expected a non-empty byte-aligned DER bit string\n"
        unless length($bits) > 1 && !ord($bits);
    return substr $bits, 1;
}

1;
