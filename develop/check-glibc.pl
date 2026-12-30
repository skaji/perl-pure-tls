use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Compress::Zlib qw(uncompress);
use File::Temp;
use MIME::Base64 qw(decode_base64);
use lib 'lib';

# Check the distributed objects. A host rebuild may use a newer libc.
for my $target (qw(linux_arm64 linux_amd64)) {
    require "Perl/Standalone/TLS/Native/Images/$target.pm";
    my $module = "Perl::Standalone::TLS::Native::Images::$target";
    my $image = $module->can('image')->();
    my $file = File::Temp->new;
    print {$file} uncompress(decode_base64($image->{data})) // die "Corrupt $target";
    close $file or die "Cannot write $file: $!";
    local $ENV{LC_ALL} = 'C';
    open my $fh, '-|', 'readelf', '-VW', "$file" or die "Cannot run readelf: $!";
    my %versions;
    while (<$fh>) {
        next unless /Name: GLIBC_(\S+)/;
        my $v = $1;
        die "$target requires GLIBC_$v\n" unless $v =~ /\A2\.(\d+)(?:\.\d+)?\z/ && $1 <= 26;
        $versions{$v} = 1;
    }
    close $fh or die "readelf failed for $target";
    die "No glibc versions for $target" unless %versions;
    say "$target glibc versions: ", join(', ', sort keys %versions);
}
